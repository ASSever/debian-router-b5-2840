#!/usr/bin/env python3
"""Exercise offline service owners only in a disposable stage67 Debian guest.

cycle stops the guest monitor and explicit proxy temporarily. faults uses a
private mount namespace. offline waits for the real timer. reboot leaves an
operation armed for a separate guest reboot, followed by check.
"""
import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess as sp
import time

CURRENT = Path("/opt/debian-router-b5-2840/current")
PRIVATE = Path("/var/lib/stage67-private")
RECEIPT = PRIVATE / "service-boot"
BOOT = Path("/proc/sys/kernel/random/boot_id")
ACTIVE = Path("/var/lib/debian-router-coordinator.pending")
STORE = Path("/var/lib/debian-router-services")
AGENT = Path("/var/lib/debian-router-agent")
ROOT = Path("/var/lib/private/debian-router-b5-2840")
DB = ROOT / "router.db"
SCHEDULE = ROOT / "archive-schedule.json"
MON = ROOT.with_name("debian-router-monitor") / "ui.json"
DDNS = ROOT.with_name("debian-router-ddns")
MQTT = ROOT.with_name("debian-router-mqtt")
PROXY = AGENT / "proxy-routing"
ZAPRET = Path("/etc/debian-router-b5-2840/zapret")
PRESET = AGENT / "sqm-profile.json"
PREFIX = [str(CURRENT / "router-api"), "config-rehearsal", "services"]
DEV = {"zone": "enp2s0", "mac": "02:62:35:18:00:02", "name": "qa-offline", "comment": "", "offline_after_minutes": 35}
PAIR = {"device": DEV, "schedule": {"hours": 24, "keep": 6, "mib": 128}}
SQL = " FROM device_profiles WHERE zone=? AND mac=?"
KEY = DEV["zone"], DEV["mac"]
CORE = ["api", "agent", "metrics", "monitor", "sing-box", "ddns", "mqtt", "zapret", "lan-dnsmasq"]


def run(*args):
    return sp.check_output(args, stderr=sp.PIPE, timeout=40).strip()


def unit(action, *names):
    run("systemctl", action, *["debian-router-" + n + ".service" for n in names])


def generations():
    names = ["debian-router-" + n + ".service" for n in CORE] + ["ssh.service", "systemd-networkd.service"]
    return run("systemctl", "show", "-p", "Id,LoadState,UnitFileState,ActiveState,MainPID,NRestarts,InvocationID", *names)


def call(*args, patch=None, reject=False, cmd=PREFIX, retry=False):
    raw = json.dumps(patch).encode() if patch is not None else b""
    for _ in range(10):
        reply = sp.run([*cmd, *args], input=raw, capture_output=True, timeout=75)
        if reply.returncode != 75 or reject and not retry or ACTIVE.exists() and args[0] == "apply":
            break
        time.sleep(0.25)
    if reject:
        assert reply.returncode and not reply.stdout
        return reply.stderr
    if reply.returncode:
        raise RuntimeError(f"{args[0]} failed with {reply.returncode}")
    assert not reply.stderr and b"qa-offline" not in reply.stdout and b"secret-" not in reply.stdout
    return json.loads(reply.stdout)


def props(path, timed=False):
    if not path.exists() and not path.is_symlink():
        return None
    s = path.lstat()
    content = os.readlink(path) if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
    return [s.st_uid, s.st_gid, s.st_mode, content, *([s.st_mtime_ns, s.st_ino] if timed else [])]


def database():
    with contextlib.closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        profile = db.execute("SELECT name,comment,offline_after_minutes,revision" + SQL, KEY).fetchone()
        policy = db.execute("SELECT value FROM settings WHERE key='admin.session_policy'").fetchone()
        sessions = db.execute("SELECT count(*) FROM sessions").fetchone()
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        return profile, policy, sessions


def preview(patch):
    view = call("preview", patch=patch)
    assert view["stage"] == "prepared-preview" and view["owners"]
    return view["id_prefix"] + secrets.token_hex(8), view["revision"]


def apply(patch):
    key, rev = preview(patch)
    result = call("apply", key, rev, patch=patch)
    assert result["stage"] == "waiting" and result["deadline_us"] > time.monotonic() * 1e6
    assert call("apply", key, rev, patch=patch) == result == call("status", key)
    assert call("recover", key) == result
    assert ACTIVE.exists() and (STORE / "scratch/services").stat().st_mode & 0o777 == 0o600
    return key, rev


def clean(key, expected="rolled-back"):
    assert not ACTIVE.exists() and not (STORE / "scratch").exists()
    assert call("status", key)["stage"] == expected
    assert call("confirm", key)["stage"] == expected
    assert call("cancel", key)["stage"] == expected
    assert not list(Path("/etc/systemd/system").glob("debian-router-trial-*"))


def create(path, obj):
    with path.open("xb") as f:
        f.write(obj if isinstance(obj, bytes) else json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())
    owner = path.parent.stat()
    os.chown(path, owner.st_uid, owner.st_gid)
    return path


def config(path):
    return json.loads(path.read_bytes())


def key_material():
    key = bytearray(os.urandom(32))
    key[0] &= 248
    key[31] = key[31] & 127 | 64
    return base64.b64encode(key).decode()


@contextlib.contextmanager
def fixtures():
    assert not any(p.exists() or p.is_symlink() for p in (SCHEDULE, MON, DDNS, MQTT, PRESET, ZAPRET,
                                                         AGENT / "vpn", AGENT / "vpn-client", PROXY / "generation-180"))
    assert os.readlink(PROXY / "active") == "initial"
    with contextlib.ExitStack() as stack:
        paths = []

        def folder(path, dynamic=False):
            path.mkdir(mode=0o700)
            if dynamic:
                os.chown(path, 65534, 65534)
            stack.callback(path.rmdir)

        def file(path, data):
            paths.append(create(path, data))
            stack.callback(path.unlink)

        def link(path, dest):
            path.symlink_to(dest)
            paths.append(path)
            stack.callback(path.unlink)

        for directory in (DDNS, MQTT):
            folder(directory, True)
            file(directory / ("secret-" + "a" * 32), {"username": "lab", "password": secrets.token_hex(24)})
        file(DDNS / "profiles.json", {"Revision": "b" * 32, "Profiles": [{
            "id": "lab", "type": "A", "provider": "dual", "device": "enp1s0", "enabled": False,
            "allow_private": False, "endpoint": "https://provider.invalid/nic/update", "record": "lab.invalid",
            "interface": "enp1s0", "address_url": "", "interval_seconds": 300, "Key": "a" * 32}]})
        file(MQTT / "settings.json", {"Revision": "d" * 32, "Key": "a" * 32, "Settings": {
            "enabled": False, "broker": "mqtts://broker.invalid:8883", "client_id": "lab", "ca": "",
            "topic_prefix": "lab/router", "interval_seconds": 30, "home_assistant_discovery": False, "plain_lan": False}})
        if not ZAPRET.parent.exists():
            folder(ZAPRET.parent)
        folder(ZAPRET)
        for tag, profile in (("00000001", "alt11"), ("00000002", "alt11-tcp")):
            sub = ZAPRET / ("profile." + tag)
            folder(sub)
            file(sub / "profile", (profile + "\n").encode())
            file(sub / "exclude-hosts.txt", b"host.invalid\n")
        link(ZAPRET / "current", ZAPRET / "profile.00000001")
        gen = PROXY / "generation-180"
        folder(gen)
        file(gen / "profile.json", {"default": "block", "groups": [], "rules": []})
        file(gen / "config.json", {"log": {"disabled": True}, "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
                                   "inbounds": [{"type": "mixed", "tag": "local-proxy", "listen": "127.0.0.1", "listen_port": 11080}],
                                   "outbounds": [{"type": "direct", "tag": "direct"}],
                                   "route": {"rules": [{"inbound": ["local-proxy"], "action": "reject"}],
                                             "default_domain_resolver": "local-dns", "final": "direct"}})
        paths.append(PROXY / "active")
        server, client = AGENT / "vpn", AGENT / "vpn-client"
        folder(server)
        folder(client)
        private, remote = key_material(), key_material()
        for rev, port in (("e" * 32, 51820), ("f" * 32, 51821)):
            file(server / rev, {"Revision": rev, "Server": {"address": "10.44.0.1/24", "endpoint": f"192.0.2.9:{port}"},
                                "Key": private, "Peers": [], "Secrets": {}})
            keep = port - 51800
            body = (f"[Interface]\nPrivateKey={private}\nAddress=10.44.0.2/32,2001:db8:1::2/128\nDNS=192.0.2.53\n"
                    f"[Peer]\nPublicKey={remote}\nEndpoint=192.0.2.9:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive={keep}\n")
            file(client / rev, {"Revision": rev, "Config": body, "Profile": {
                "selected": {"mode": "kill", "ipv4": "192.0.2.4", "ipv6": "2001:db8::4", "mac": DEV["mac"]},
                "tunnel4": "10.44.0.2", "tunnel6": "2001:db8:1::2", "endpoint": "192.0.2.9:51820",
                "dns": "192.0.2.53", "keepalive": keep, "allowed_ips": "0.0.0.0/0, ::/0"}})
        for root in (server, client):
            link(root / "active", "e" * 32)
        yield paths + [MON, PRESET, SCHEDULE]

def cycle():
    baseline = database()
    assert baseline[0] is None
    startup = {"startup": {"id": "monitor", "mode": "disabled"}}
    original = generations()
    key, _ = apply(startup)
    assert run("systemctl", "show", "-P", "UnitFileState", "debian-router-monitor") == b"disabled"
    assert run("systemctl", "is-active", "debian-router-monitor") == b"active"
    assert call("cancel", key)["stage"] == "rolled-back"
    clean(key)
    assert original == generations()
    print("PASS boot mode separate from active process")
    for name in ("monitor", "sing-box"):
        assert run("systemctl", "is-enabled", "debian-router-" + name) == b"enabled"
    run("systemctl", "disable", "--now", "debian-router-monitor", "debian-router-sing-box")
    try:
        frozen = generations()
        with fixtures() as files:
            full = {**PAIR, "panel": {"idle": 9, "absolute": 60},
                    "monitor": {"interval_seconds": 19, "timeout_seconds": 3, "dns_server": "",
                                "targets": [{"name": "local", "kind": "tcp", "path": "local", "address": "127.0.0.1:11080"}]},
                    "mqtt_interval_seconds": 90, "ddns": {"id": "lab", "interval_seconds": 180},
                    "proxy_generation": "generation-180", "vpn_generation": "f" * 32, "vpn_client_generation": "f" * 32,
                    "zapret_generation": "profile.00000002", "sqm_preset": {"mode": "cake", "up_kbit": 1024, "down_kbit": 3072, "overhead": 16}}

            def capture(timed=False):
                return [props(p, timed) for p in files]

            old, db = capture(True), props(DB, True)
            assert not (Path("/run/debian-router-sqm") / "state.json").exists()
            for field in full:
                try:
                    preview({field: full[field]})
                except RuntimeError as error:
                    raise RuntimeError(f"unavailable adapter {field}") from error
            for bad in ({"device": {**DEV, "zone": "wrong"}}, {"startup": {"id": "absent", "mode": "enabled"}}, {"proxy_generation": "../initial"},
                        {"ddns": {"id": "missing", "interval_seconds": 80}}, {"panel": {"idle": 61, "absolute": 60}},
                        {"schedule": {"enabled": True}}, {"unknown": True}):
                call("preview", patch={**full, **bad}, reject=True)
            secret = MQTT / ("secret-" + "a" * 32)
            shadow = secret.with_suffix(".missing")
            secret.rename(shadow)
            try:
                call("preview", patch=full, reject=True)
            finally:
                shadow.rename(secret)
            key, rev = preview(full)
            call("apply", key, "0" * 64, patch=full, reject=True)
            assert not ACTIVE.exists() and old == capture(True) and db == props(DB, True)
            print("PASS read-only preview, absence, missing credentials, unknown and stale input")
            before = capture()
            key, rev = apply(full)
            call("apply", key, rev, patch=PAIR, reject=True)
            row, policy, sessions = database()
            assert row == ("qa-offline", "", 35, 1) and json.loads(policy[0]) == full["panel"] and sessions == baseline[2]
            assert config(MON) == full["monitor"] and config(PRESET) == full["sqm_preset"]
            assert config(DDNS / "profiles.json")["Profiles"][0]["interval_seconds"] == 180
            assert config(MQTT / "settings.json")["Settings"]["interval_seconds"] == 90
            assert os.readlink(PROXY / "active") == "generation-180"
            assert os.readlink(ZAPRET / "current") == str(ZAPRET / "profile.00000002")
            for name in ("vpn", "vpn-client"):
                assert os.readlink(AGENT / name / "active") == "f" * 32
            assert config(SCHEDULE)["keep"] == 6 and not config(SCHEDULE)["enabled"]
            assert frozen == generations()
            for index, path in enumerate(files):
                if str(path.name).startswith("secret-") or path.name in ("e" * 32, "f" * 32):
                    assert path.read_bytes() not in (STORE / "scratch/services").read_bytes()
                    assert props(path, True) == old[index]
            assert call("cancel", key)["stage"] == "rolled-back"
            clean(key)
            assert call("apply", key, rev, patch=full)["stage"] == "rolled-back"
            assert before == capture() and database() == baseline and frozen == generations()
            print("PASS devices, policy, monitor, DDNS, MQTT, proxy, both VPN owners, Zapret, SQM, schedule, reverse restoration")
    finally:
        if not ACTIVE.exists():
            run("systemctl", "enable", "--now", "debian-router-sing-box", "debian-router-monitor")
    assert run("systemctl", "is-active", "debian-router-monitor") == b"active"


def faults():
    assert not SCHEDULE.exists()
    before = generations(), database()
    assert before[1][0] is None
    source = {"revision": "lab", "enabled": False, "hours": 24, "keep": 7, "mib": 128, "recipient": ""}
    create(SCHEDULE, source)
    try:
        original = props(SCHEDULE, True)
        patch = {**PAIR, "panel": {"idle": 10, "absolute": 90}, "startup": {"id": "monitor", "mode": "disabled"}}
        key, rev = preview(patch)
        ns = ["unshare", "--mount", "--propagation", "private", "sh", "-ec"]
        ro = ns + ['mount --bind "$1" "$1"; mount -o remount,bind,ro "$1"; shift; exec "$@"',
                   "--", "/etc/systemd/system", *PREFIX]
        small = ns + ['d=$1; shift; exec 4<"$d/decisions"; mount -t tmpfs -o size=1M,mode=0700 tmpfs "$d"; '
                      'umask 077; cat <&4 >"$d/decisions"; exec "$@"', "--", str(STORE), *PREFIX]
        assert b"insufficient preparation space" in call("apply", key, rev, patch=patch, reject=True, cmd=small, retry=True)
        assert not ACTIVE.exists() and original == props(SCHEDULE, True)
        call("apply", key, rev, patch=patch, reject=True, cmd=ro, retry=True)
        assert call("recover", key)["stage"] == "rolled-back"
        clean(key)
        assert original == props(SCHEDULE, True) and (generations(), database()) == before
        key, rev = preview(patch)
        for _ in range(10):
            with sp.Popen([*PREFIX, "apply", key, rev], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as process:
                process.stdin.write(json.dumps(patch).encode())
                process.stdin.close()
                deadline = time.monotonic() + 15
                while process.poll() is None and time.monotonic() < deadline:
                    if ACTIVE.exists() and config(ACTIVE)["Body"]["Stage"] == "applying" and database()[0]:
                        break
                    time.sleep(0.005)
                if process.poll() == 75:
                    assert not ACTIVE.exists()
                    time.sleep(0.3)
                    continue
                assert process.poll() is None
                process.kill()
                assert process.wait(timeout=10) == -9
                break
        assert database()[0] and original == props(SCHEDULE, True)
        assert call("status", key)["stage"] == "applying"
        assert call("recover", key)["stage"] == "rolled-back"
        clean(key)
        assert (generations(), database()) == before
        print("PASS insufficient space, unavailable timer and SIGKILL between owners")
        key, rev = preview(patch)
        # Bind only the last owner to itself so the final rename fails with EBUSY.
        ns = ["unshare", "--mount", "--propagation", "private", "sh", "-ec",
              'mount --bind "$1" "$1"; shift; exec "$@"', "--", str(SCHEDULE)]
        msg = call("apply", key, rev, patch=patch, reject=True, cmd=ns + PREFIX, retry=True)
        assert b"was rolled back" in msg
        clean(key)
        assert original == props(SCHEDULE, True) and (generations(), database()) == before
        print("PASS failed final schedule rename compensated devices, panel and startup")
        key, rev = apply({"schedule": PAIR["schedule"]})
        call("confirm", key, reject=True, cmd=ro, retry=True)
        assert ACTIVE.exists() and call("recover", key)["stage"] == "confirmed"
        clean(key, "confirmed")
        assert call("apply", key, rev, patch={"schedule": PAIR["schedule"]})["stage"] == "confirmed"
        assert config(SCHEDULE)["keep"] == 6
        key, _ = apply({"schedule": {"keep": 7, "hours": 24, "mib": 128}})
        assert call("confirm", key)["stage"] == "confirmed"
        clean(key, "confirmed")
        assert config(SCHEDULE)["keep"] == 7 and config(SCHEDULE)["revision"] != source["revision"]
        assert (generations(), database()) == before
        print("PASS interrupted cleanup after durable confirmation, replay, second operation")
    finally:
        if not ACTIVE.exists():
            SCHEDULE.unlink()


def recovery(mode):
    if mode == "check":
        key, boot, access = json.loads(RECEIPT.read_bytes())
        assert BOOT.read_text() != boot
        clean(key)
        assert not SCHEDULE.exists() and database()[0] is None and props(DB)[:3] == access
        RECEIPT.unlink()
        print("PASS boot recovery of both owners")
        return
    assert not RECEIPT.exists() and not SCHEDULE.exists() and database()[0] is None
    access = props(DB)[:3]
    key, _ = apply(PAIR)
    assert database()[0] == ("qa-offline", "", 35, 1) and config(SCHEDULE)["keep"] == 6
    if mode == "reboot":
        with RECEIPT.open("x") as f:
            json.dump([key, BOOT.read_text(), access], f)
        print("PASS service owners prepared for next guest boot")
        return
    deadline = call("status", key)["deadline_us"] / 1e6
    unit("stop", "api", "agent")
    while ACTIVE.exists() and time.monotonic() < deadline + 60:
        time.sleep(0.2)
    assert not ACTIVE.exists() and time.monotonic() >= deadline
    print("timer overhead", round(time.monotonic() - deadline, 2))
    clean(key)
    assert database()[0] is None and not SCHEDULE.exists() and props(DB)[:3] == access
    unit("start", "agent", "api")
    print("PASS offline service recovery independent of API and agent")


def preset_export():
    from portable_http_vm import session
    assert not PRESET.exists()
    p = {"mode": "cake", "up_kbit": 1024, "down_kbit": 3072, "overhead": 16}
    key, _ = apply({"sqm_preset": p})
    assert call("confirm", key)["stage"] == "confirmed"
    clean(key, "confirmed")
    saved = props(PRESET, True)
    try:
        request = session(PRIVATE)
        try:
            _, body = request("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
            pair = json.loads(body)
            services = json.loads(pair["json"])["sections"]["services"]
            assert services["sqm_preset"] == p and "sqm" not in services
            _, compared = request("POST", "/api/config/compare", pair["yaml"].encode(), "application/yaml")
            assert json.loads(compared)["rows"] == []
            assert props(PRESET, True) == saved
        finally:
            request("DELETE", "/api/auth/session", expected=(204,))
    finally:
        if props(PRESET, True) == saved:
            PRESET.unlink()
    print("PASS offline SQM preset committed, JSON/YAML agree with saved setting, no queue")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=["cycle", "export", "faults", "offline", "reboot", "check"])
    args = parser.parse_args()
    if not __debug__ or os.geteuid() or os.uname().nodename != "b5-step96" or run("systemd-detect-virt") != b"kvm":
        raise RuntimeError("disposable KVM only")
    os.umask(0o077)
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    assert not PRIVATE.is_symlink() and not PRIVATE.stat().st_uid and not PRIVATE.stat().st_mode & 0o077
    assert (PRIVATE / "fixture-admin").is_file() and not ACTIVE.exists()
    if args.mode == "cycle":
        cycle()
    elif args.mode == "export":
        preset_export()
    elif args.mode == "faults":
        faults()
    else:
        recovery(args.mode)


if __name__ == "__main__":
    main()
