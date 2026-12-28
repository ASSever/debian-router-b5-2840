"""Clean restore exercise, only for the isolated Debian stage67 KVM lab.

The source is deliberately synthetic. Keep the target's independent login,
SSH, certificate and an external WAN observer throughout every transition.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import time

import clean_target_vm as pre
import operation_vm as op
from operation_vm import linked, x

D = Path("/run/clean183")
DDNS = Path("/var/lib/private/debian-router-ddns/profiles.json")
MARK = x.PRIVATE / "clean-recovery"


def source(client):
    assert not DDNS.exists()
    x.ORIGINAL_ACCESS = x.mixed_groups()
    base = op.exported(client)
    linked.probes()
    target = linked.projected(linked.linked({"candidate": base}, x.BASE))["candidate"]
    services = target["sections"]["services"]
    services["schedule"].update(keep=6)
    services["panel"].update(idle_minutes=240)
    pending = op.apply(client, target, op.preview(client, target))
    op.confirm(client, pending, x.BASE)
    assert op.exported(client) == target
    linked.probes(active=True)
    # Seed two offline profiles only on the synthetic source. No credentials,
    # worker activation or HTTP requests to a provider.
    profile = dict(id="first", provider="dual", device="enp1s0", type="AAAA",
                   enabled=False, endpoint="https://dns.example.test/nic/update",
                   record="host.example.test", interface="enp1s0", interval_seconds=60,
                   allow_private=False, address_url="", Key="")
    st = DDNS.parent.stat()
    with DDNS.open("x") as f:
        json.dump(dict(Revision=secrets.token_hex(16), Profiles=[profile]), f)
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
    with sqlite3.connect("file:" + str(pre.STATE / "router.db") + "?mode=rw", uri=True) as db:
        for i in (1, 2):
            db.execute("INSERT INTO device_profiles VALUES(?,?,?,?,?,0,0,1)",
                       ("enp2s0", f"02:00:00:64:23:0{i}", f"lab {i}", "offline", i + 15))
    doc = op.exported(client)
    assert len(doc["sections"]["devices"]["items"]) == 2
    assert doc["sections"]["services"]["ddns"][0]["enabled"] is False
    print("PASS source verified")

def inputs():
    docs = {name: pre.protected(D / name) for name in ("package", "identity", "sha256")}
    docs["admin"] = pre.protected(x.PRIVATE / "fixture-admin")
    docs["lan"] = pre.protected(x.PRIVATE / "lan.crt")
    data = pre.protected(D / "snapshot.age")
    assert hashlib.sha256(data).hexdigest() == docs["sha256"].decode().strip()
    # This observation has no write authority. A missing report does not
    # identify the cause. Never retry a mutation or a differing port map.
    for attempt in range(4):
        try:
            pair = pre.invoke("ports", {"admin": docs["admin"]})
            break
        except RuntimeError as err:
            if attempt == 3 or x.ACTIVE.exists() or err.args != ("ports", 1, "no-report"):
                raise
            print("No port report, retrying observation", flush=True)
            time.sleep(1)
    for role, suffix in (("wan", "11"), ("lan", "13")):
        actual = Path("/sys/class/net", pair[role], "address").read_text().strip()
        assert actual == "52:54:00:64:00:" + suffix
    docs["ports"] = json.dumps(pair, separators=(",", ":")).encode()
    return docs, data


def prepare(docs, data, equal=False):
    for attempt in range(4):
        try:
            report = pre.invoke("prepare-restore", docs, data)
            break
        except RuntimeError as err:
            if (attempt >= 3 or x.ACTIVE.exists()
                    or err.args != ("prepare-restore", 1, ["target_busy_or_changed"])):
                raise
            print("Retry read-only preparation", flush=True)
            time.sleep(1)
    assert report["readiness"] == "full", report["obstacles"]
    assert report["package_checked"] and report["candidate_checked"]
    assert len(report["coverage"]) == 36 and report["ports"] == "confirmed-target-pair"
    assert report["dependencies"]["sessions"] == "never"
    assert report["dependencies"]["disabled-ddns"] == "disabled-reenter-before-activation"
    if equal:
        assert report["stage"] == "equal" and not report.get("changes") and "approval" not in report
        print("PASS 36 groups, no residual changes or write approval")
        return
    assert report["stage"] == "ready" and report["approval"]
    docs["approval"] = report["approval"].encode()
    print("PASS ready", sorted(report["changes"]), flush=True)

def apply(docs, data, success=True, readonly=False, bad_group=False):
    for attempt in range(4):
        code, result = attempt_restore(docs, data, readonly, bad_group)
        # Re-submit only an identical, generation-bound local request.
        if (result.get("obstacles") == ["target_busy_or_changed"] and attempt < 3
                and not x.ACTIVE.exists()):
            print("Retry after busy preflight", flush=True)
            time.sleep(1)
            continue
        if (code == 0) != success:
            raise RuntimeError("restore", code, result.get("obstacles"))
        return result


def attempt_restore(docs, data, readonly, bad_group):
    # The privileged writer needs its normal owner paths and unit lifecycle.
    # All credential files are root-only inside tmpfs, including the approval.
    with pre.tempfile.TemporaryDirectory(dir="/run") as tmp:
        cmd = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe"]
        for option in ("User=root", "Group=root", "SupplementaryGroups=debian-router-agent",
                       "NoNewPrivileges=yes", "UMask=0077", "LimitCORE=0", "PrivateTmp=yes",
                       "ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes",
                       "ReadWritePaths=/var/lib /etc/systemd/network /etc/systemd/system /run/lock"):
            cmd.extend(["-p", option])
        if readonly:
            cmd.extend(["-p", f"ReadOnlyPaths={DDNS.parent}"])
        if bad_group:
            cmd.extend(["-p", "Group=debian-router-agent"])
        for name, value in docs.items():
            f = Path(tmp) / name
            f.write_bytes(value)
            cmd.extend(["-p", f"LoadCredential=transfer.{name}:{f}"])
        cmd.extend(["-E", f"STATE_DIRECTORY={pre.STATE}", str(x.CURRENT / "router-api"),
                    "transfer", "restore", "--confirm"])
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=65)
        result = json.loads(proc.stdout) if proc.stdout else {}
        return proc.returncode, result


def target_login():
    op.lan_session(x.BASE + ".1", lambda send: send("GET", "/api/dashboard"))


def begin(docs, data):
    prepare(docs, data)
    reply = apply(docs, data)
    assert reply["stage"] == "waiting", reply["stage"]
    key = reply["operation"]
    again = apply(docs, data)
    assert again["operation"] == key and again["stage"] == "waiting"
    print("PASS waiting, retry same operation", flush=True)
    return key

def normalized(doc, lan):
    for row in doc["sections"]["devices"]["items"]:
        row["zone"] = lan
        key = hashlib.sha256((lan + "\0" + row["mac"]).encode()).hexdigest()[:32]
        row["id"] = "device-" + key
    doc["sections"]["devices"]["items"].sort(key=lambda row: row["id"])
    return doc


def original_checks(client, baseline, pair):
    assert not x.ACTIVE.exists() and not (op.JOURNAL / "scratch").exists()
    assert baseline == op.exported(client) and not DDNS.exists()
    assert not (pre.STATE / "archive-schedule.json").exists()
    linked.probes(lan=pair["lan"], wan=pair["wan"])
    x.check_access()


def verify_target(client, docs, data):
    pair = json.loads(docs["ports"])
    target = normalized(json.loads(pre.protected(D / "expected")), pair["lan"])
    actual = op.exported(client)
    assert all(d["zone"] == pair["lan"] for d in actual["sections"]["devices"]["items"])
    assert actual == target
    assert not op.request(client, "compare", target)[1]["rows"]
    assert not x.ACTIVE.exists() and not (op.JOURNAL / "scratch").exists()
    assert len(actual["sections"]["devices"]["items"]) == 2
    assert actual["sections"]["services"]["panel"]["idle_minutes"] == 240
    assert actual["sections"]["services"]["schedule"]["keep"] == 6
    raw = json.loads(DDNS.read_bytes())
    profile, = raw["Profiles"]
    assert profile["device"] == profile["interface"] == pair["wan"]
    assert profile["Key"] == "" and not profile["enabled"]
    assert DDNS.stat().st_mode & 0o777 == 0o600
    assert DDNS.stat().st_uid == DDNS.parent.stat().st_uid
    for field, value in (("ActiveState", "inactive"), ("UnitFileState", "disabled")):
        assert x.run("systemctl", "show", "-P", field, "debian-router-ddns") == value.encode()
    with sqlite3.connect("file:" + str(pre.STATE / "router.db") + "?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    linked.probes(active=True, lan=pair["lan"], wan=pair["wan"])
    x.check_access()
    target_login()
    prepare(docs, data, equal=True)
    print("PASS normalized full export, recovery and local identity, disabled DDNS")


def negative(client, docs, data):
    pair = json.loads(docs["ports"])
    base = op.exported(client)
    original = linked.original()
    assert not DDNS.exists()
    target_login()
    prepare(docs, data)
    swapped = dict(pair, wan_device_id=pair["lan_device_id"])
    for name, value in (("approval", b"0." + b"0"*64), ("lan", b"invalid"),
                        ("ports", json.dumps(swapped, separators=(",", ":")).encode()),
                        ("sha256", b"0"*64), ("identity", secrets.token_hex(18).encode()),
                        ("admin", secrets.token_hex(24).encode()), ("package", b"{}")):
        invalid = dict(docs, **{name: value})
        assert apply(invalid, data, False).get("readiness") in ("impossible", None)
        assert not x.ACTIVE.exists() and original == linked.original()
    original_checks(client, base, pair)
    print("PASS negative credentials, package, approval, role substitution, TLS")


def previous_refused():
    # Probe the last accepted pre-transfer installer, never its recovery worker.
    version = "1.1.0-rc.38"
    kit = Path("dist", version).resolve()
    installer = kit / "install.sh"
    digest = "64dfc42489297c1ec3fa95020ac1561c36463f28f1482d26f79484e19cadb22e"
    assert hashlib.sha256(installer.read_bytes()).hexdigest() == digest
    pending = x.ACTIVE.read_bytes()
    before = x.CURRENT.resolve()
    installed = (x.CURRENT / "VERSION").read_text().strip()
    assert installed in (version, "1.1.0-rc.39", "1.1.0-rc.40")

    def refused(candidate, code, reason):
        directory = Path("dist", candidate).resolve()
        proc = subprocess.run(["sh", installer, "--offline", directory, "--install-version", candidate],
                              capture_output=True, timeout=60)
        assert proc.returncode == code and reason in proc.stderr
        assert x.ACTIVE.read_bytes() == pending and x.CURRENT.resolve() == before

    if installed != version:
        # Order is checked even before the lock that guards a pending operation.
        refused(version, 5, b"Downgrade rejected.")
        print("PASS preceding installer refused downgrade", flush=True)
    refused(installed, 7, b"Finish configuration recovery with the current release first.")
    print("PASS preceding installer required current recovery", flush=True)


def faults(client, docs, data):
    pair = json.loads(docs["ports"])
    base = op.exported(client)
    original = linked.original()
    prepare(docs, data)
    assert apply(docs, data, False, bad_group=True) == {}
    denied = apply(docs, data, False, readonly=True)
    assert denied["stage"] == "rolled-back"
    assert apply(docs, data, False)["stage"] == "rolled-back"
    assert original == linked.original()
    original_checks(client, base, pair)
    print("PASS read-only service refused and compensated, nonzero repeat")
    for stage in ("arming", "applying"):
        prepare(docs, data)
        key = op.interrupt(stage, lambda: apply(docs, data, False), transfer=True)
        assert json.loads(x.ACTIVE.read_bytes())["Body"]["Stage"] == stage
        assert (linked.original() == original) == (stage == "arming")
        op.recover(key, "rolled-back")
        assert original == linked.original()
        original_checks(client, base, pair)
        replay = apply(docs, data, False)
        assert replay["operation"] == key and replay["stage"] == "rolled-back"
        print("PASS before decision", stage)
    key = begin(docs, data)
    state = op.wait_status(client, key, "waiting")
    assert state["verified"]
    linked.probes(active=True, lan=pair["lan"], wan=pair["wan"])
    previous_refused()
    result = op.request(client, "cancel", op.form(id=key))[1]
    assert result["stage"] == "rolled-back"
    assert original == linked.original()
    original_checks(client, base, pair)
    print("PASS explicit cancellation and exact owner metadata")


def commit(client, docs, data, crash=False):
    key = begin(docs, data)
    pair = json.loads(docs["ports"])
    state = op.wait_status(client, key, "waiting")
    assert state["verified"]
    linked.probes(active=True, lan=pair["lan"], wan=pair["wan"])

    def decide(send):
        status = op.readback(send, key)
        payload = op.form(id=key, proof=status["proof"], client_verified=True)
        if crash:
            assert op.interrupt("confirmed", lambda: send(
                "POST", op.PREFIX + "confirm", payload, (503,))) == key
        else:
            assert send("POST", op.PREFIX + "confirm", payload)["stage"] == "confirmed"

    op.lan_session(x.BASE + ".1", decide)
    if crash:
        assert json.loads(x.ACTIVE.read_bytes())["Body"]["Stage"] == "confirmed"
        print("PASS interrupted after durable decision, reboot required")
        return key
    assert apply(docs, data)["stage"] == "confirmed"
    verify_target(client, docs, data)
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=("source", "negative", "faults", "pending", "returned",
                                         "commit", "crash", "after", "repeat", "timeout"))
    args = parser.parse_args()
    assert os.geteuid() == 0 and x.run("systemd-detect-virt") == b"kvm"
    assert x.run("hostname") == b"b5-step96"
    assert (x.CURRENT / "VERSION").read_text().strip() == args.version
    os.umask(0o077)
    client = x.session(x.PRIVATE)
    try:
        if args.mode == "source":
            source(client)
            return
        x.ORIGINAL_ACCESS = x.mixed_groups()
        target_login()
        docs, data = inputs()
        pair = json.loads(docs["ports"])
        if args.mode == "negative":
            negative(client, docs, data)
        elif args.mode == "faults":
            faults(client, docs, data)
        elif args.mode in ("pending", "timeout", "commit", "crash"):
            base = op.exported(client)
            original_checks(client, base, pair)
            if args.mode in ("pending", "timeout"):
                key = begin(docs, data)
                linked.probes(active=True, lan=pair["lan"], wan=pair["wan"])
                if args.mode == "timeout":
                    until = time.monotonic() + 160
                    while x.ACTIVE.exists() and time.monotonic() < until:
                        time.sleep(1)
                    assert op.wait_status(client, key, "rolled-back")["reason"] == "expired"
                    original_checks(client, base, pair)
                    print("PASS independent expiry")
                    return
            else:
                key = commit(client, docs, data, args.mode == "crash")
            MARK.write_text(json.dumps(dict(id=key, base=op.digest(base), boot=linked.BOOT.read_text())))
        elif args.mode in ("returned", "after"):
            record = json.loads(pre.protected(MARK))
            assert record["boot"] != linked.BOOT.read_text()
            stage = "confirmed" if args.mode == "after" else "rolled-back"
            op.wait_status(client, record["id"], stage)
            if stage == "confirmed":
                verify_target(client, docs, data)
            else:
                base = op.exported(client)
                assert op.digest(base) == record["base"]
                original_checks(client, base, pair)
            print("PASS boot", stage)
            MARK.unlink()
        else:
            before = (op.JOURNAL / "decisions").read_bytes()
            verify_target(client, docs, data)
            assert before == (op.JOURNAL / "decisions").read_bytes()
            print("PASS reimport no-op")
    finally:
        op.logout(client)


if __name__ == "__main__":
    main()
