"""Step 191. One disposable router per execution with no host link.

Use a new private working directory per mode and the same empty mount
target across boots. The caller schedules 'active' and 'off' on new boots.
All key material belongs to this synthetic pair and stays in that directory.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import resource
import re
import subprocess as sp
import sys
import time

from tun_lab import run, ns, spawn
from transparent_lab import AGENT, LAB, WAN, LAN, DIRECT, CLIENT
from wireguard_client_lab import change, status, profile, TARGETS, INSIDE
from wireguard_psk_lab import sandbox, topology, set_config, traffic, SELECTED, STATE, DNS, OTHER
import wireguard_lab as server

HERE = Path.cwd()
DATA = HERE / "state"
INTENT = STATE / "vpn-startup.json"
GUARD = STATE / "vpn-guard.json"
EDGE = ("table", "inet", "debian_router_edge")


def startup(*args, reject=False):
    p = sp.run([AGENT, "vpn-startup", *args], capture_output=True, timeout=70)
    if reject:
        assert p.returncode and not p.stdout
        return
    assert not p.returncode, (args[0], json.loads(p.stdout)["reason"] if p.stdout else p.returncode)
    info = json.loads(p.stdout)
    assert not {"digest", "resolver", "token", "generation", "key"} & info.keys()
    return info


def report(mode, role=None, command="status"):
    result = startup(command)
    assert result["mode"] == mode and result.get("role") == role, result.get("reason")
    assert result.get("reason") is None
    for side in ("server", "client"):
        assert result[side+"_active"] == (side == role)
    return result


def client_peer(stack, new):
    saved = HERE / "peer.conf"
    if new:
        local, remote, psk = [run("wg", "genkey") for _ in range(3)]
        pub = run("wg", "pubkey", data=local + "\n")
        other = run("wg", "pubkey", data=remote + "\n")
        cfg = profile(local, other).replace("DNS = 10.77.0.1\n", "")
        cfg = cfg.replace("[Peer]\n", "[Peer]\nPresharedKey = " + psk + "\n")
        change("import", config=cfg, selection=SELECTED)
        with saved.open("x") as f:
            f.write(f"[Interface]\nPrivateKey={remote}\nListenPort=51828\n"
                    f"[Peer]\nPublicKey={pub}\nAllowedIPs=10.77.0.2/32,fd77::2/128\nPresharedKey={psk}\n")
    ns(WAN, "ip", "link", "add", "remote", "type", "wireguard")
    set_config("remote", saved.read_text(), WAN)
    for addr in ("10.77.0.1/24", "fd77::1/64"):
        ns(WAN, "ip", "addr", "add", addr, "dev", "remote")
    ns(WAN, "ip", "link", "set", "remote", "up")
    spawn(stack, WAN, sys.executable, "-B", DNS, "dns")
    for addr in TARGETS:
        for proto in ("tcp", "udp"):
            for port in ("9108", "9109"):
                spawn(stack, WAN, sys.executable, "-B", LAB, "echo", addr, proto, port)
    time.sleep(.65)


def server_peer(stack, new):
    if new:
        server.change("configure", server=server.SERVER)
        server.change("add", peer=server.ONE)
        with (HERE/"peer.conf").open("xb") as f:
            f.write(server.change("export", name="one", confirm_secret=True, raw=True))
    server.wire(stack, "test191a", (HERE/"peer.conf").read_bytes())
    for proto in ("tcp", "udp"):
        spawn(stack, LAN, sys.executable, "-B", LAB, "echo", CLIENT, proto, "9112")
    time.sleep(.5)


def verify(role, active):
    if role == "client":
        if active:
            assert change("probe")["probe"] == "ok"
            assert status()["dns_source"] == "selected"
            traffic(INSIDE)
            assert run(AGENT, "vpn-guard", "verify") == "ready"
        else:
            assert run(AGENT, "vpn-guard", "verify") == "waiting"
            assert status()["kill_switch"] == "blocked"
            for addr in TARGETS:
                server.ping(LAN, addr, False)
                server.ping(OTHER, addr, True)
    elif active:
        # The client's keepalive can precede the listener on a fresh boot.
        server.reconnect("test191a", (HERE/"peer.conf").read_bytes())
        server.ping("test191a", CLIENT, True)
        server.ping("test191a", "192.0.2.101", False)
        for proto in ("tcp", "udp"):
            assert ns("test191a", sys.executable, "-B", LAB, "probe", CLIENT, proto,
                      "9112", "10.73.0.2") == "10.73.0.2"
        assert server.call("status")["peers"][0]["handshake_unix"] > 0
    else:
        server.ping("test191a", CLIENT, False)
        assert not run("ss", "-H", "-uan", "sport", "=", "51820")
    assert Path("/sys/class/net/b5wgc").exists() == (role == "client" and active)
    assert Path("/sys/class/net/b5wgs").exists() == (role == "server" and active)


def snapshot():
    return (INTENT.read_bytes(), run("ip", "-o", "link", "show", "type", "wireguard"),
            sorted(re.sub(r"owner_[a-f0-9]{32}_([0-9]+)", r"owner_NONCE_\1", t.strip())
                   for t in run("nft", "-s", "list", "ruleset").split("table ")[1:]),
            run("ip", "-4", "rule"), run("ip", "-6", "rule"))


def recheck(role, edge):
    before = snapshot()
    report("auto", role, "restore")
    assert snapshot() == before
    if role == "client":
        for family, priority in (("-4", "24160"), ("-4", "24161"), ("-6", "24160")):
            run("ip", family, "rule", "del", "pref", priority)
        foreign = ("pref", "24160", "from", "192.0.2.222", "lookup", "main")
        run("ip", "-4", "rule", "add", *foreign)
        assert startup("status")["reason"] == "interface_or_rules_conflict"
        with sp.Popen([AGENT, "vpn-startup", "restore"], stdout=sp.PIPE, stderr=sp.PIPE) as worker:
            time.sleep(2)
            assert worker.poll() is None
            assert "192.0.2.222" in run("ip", "-4", "rule", "show", "pref", "24160")
            assert not run("ip", "-4", "rule", "show", "pref", "24161")
            run("ip", "-4", "rule", "del", *foreign)
            result = json.loads(worker.communicate(timeout=40)[0])
            assert worker.returncode == 0 and result["attempts"] > 1
        assert snapshot() == before
        verify(role, True)
        print("PASS foreign priority preserved, missing dual rules and probe restored")
    run("nft", "-f", "-", data="delete table inet debian_router_edge\n"+edge+"\n")
    assert startup("status")["reason"] == "interface_or_rules_conflict"
    report("auto", role, "restore")
    after = snapshot()
    assert after == before, [i for i, pair in enumerate(zip(before, after)) if pair[0] != pair[1]]
    verify(role, True)
    print("PASS", role, "no duplicate after second restore or edge replacement")


def enable(role):
    token = report("off")["revision"]
    startup(role+"-auto", token, "initial", reject=True)
    live = change("enable", resolver="10.77.0.1") if role == "client" else server.change("enable")
    report("once", role)
    verify(role, True)
    report("once", role, "restore")
    assert not INTENT.exists()
    startup(role+"-auto", token, live["revision"])
    assert INTENT.stat().st_mode & 0o777 == 0o600 and INTENT.stat().st_uid == 0
    auto = report("auto", role)
    startup("cancel", token, reject=True)
    assert startup("cancel", auto["revision"])["mode"] == "once"
    startup(role+"-auto", token, live["revision"], reject=True)
    startup(role+"-auto", report("once", role)["revision"], live["revision"])
    print("PASS", role, "manual once, explicit auto, cancel without stopping, stale refusal")


def disable(role):
    token = report("auto", role)["revision"]
    if role == "client":
        change("disable")
    else:
        server.change("disable")
    assert report("off")["revision"] != token
    report("off", None, "restore")
    verify(role, False)
    print("PASS", role, "disable retained on repeated dependency start")


def negative(role, ports):
    original = INTENT.read_bytes()
    directory = STATE / ("vpn-client" if role == "client" else "vpn")
    source = (directory/"active").resolve(strict=True)
    path = STATE/"withheld"
    source.rename(path)
    try:
        assert startup("status")["reason"] == "profile_or_key_unavailable"
    finally:
        path.rename(source)
    name = "b5wgc" if role == "client" else "b5wgs"
    run("ip", "link", "add", name, "type", "dummy")
    try:
        before = run("ip", "-o", "link", "show", name)
        p = sp.run([AGENT, "vpn-startup", "restore"], capture_output=True, timeout=55)
        assert p.returncode and json.loads(p.stdout)["attempts"] == 5
        assert json.loads(p.stdout)["reason"] == "interface_or_rules_conflict"
        assert before == run("ip", "-o", "link", "show", name)
    finally:
        run("ip", "link", "del", name)
    if role == "client":
        assert run(AGENT, "vpn-guard", "verify") == "waiting"
        GUARD.rename(STATE/"saved-guard")
        try:
            assert startup("status")["reason"] == "interface_or_rules_conflict"
        finally:
            (STATE/"saved-guard").rename(GUARD)
    startup("reset-invalid", reject=True)
    INTENT.write_bytes(b"{")
    startup("status", reject=True)
    assert startup("reset-invalid")["mode"] == "off"
    assert len(list(STATE.glob("vpn-startup.json.invalid-*"))) == 1
    assert report("off", None, "restore")["mode"] == "off"
    # Restore the original test fixture for the independent WAN-loss case.
    INTENT.write_bytes(original)
    wan = ports["wan"]
    run("ip", "link", "set", wan, "down")
    assert startup("status")["reason"] == "wan_unavailable"
    with sp.Popen([AGENT, "vpn-startup", "restore"], stdout=sp.PIPE, stderr=sp.PIPE) as worker:
        time.sleep(2)
        assert worker.poll() is None
        if role == "client":
            change("disable")
        else:
            server.change("disable")
        run("ip", "link", "set", wan, "up")
        data = worker.communicate(timeout=25)[0]
        assert worker.returncode == 0 and json.loads(data)["mode"] == "off"
    report("off")
    assert not Path("/sys/class/net", name).exists()
    if role == "client":
        assert run(AGENT, "vpn-guard", "verify") == "waiting"
    else:
        INTENT.write_bytes(b"{")
        assert run(AGENT, "vpn-guard", "apply") == "error"
        startup("reset-invalid", reject=True)
        assert startup("reset-invalid", "keep-hold")["reason"] == "quarantine_until_reboot"
        assert "b5_wireguard_hold" in run("nft", "list", "tables")
        assert startup("status")["mode"] == "off"
    print("PASS", role, "missing key, foreign link untouched, five bounded attempts, WAN down, concurrent stop")


def check(role, phase):
    ports = sandbox()
    assert DATA.resolve() == DATA and DATA.stat().st_mode & 0o777 == 0o700 and DATA.stat().st_uid == 0
    run("mount", "--bind", str(DATA), str(STATE))
    assert os.path.samefile(DATA, STATE)
    expected = "waiting" if role == "client" and phase != "setup" else "off"
    if phase == "negative" and role == "client":
        GUARD.rename(STATE/"saved-guard")
        older = json.loads((STATE/"saved-guard").read_bytes())
        older["policy"]["client"]["ipv4"] = "192.0.2.222"
        canonical = json.dumps(older["policy"], separators=(",", ":")).encode()
        older["sha256"] = hashlib.sha256(canonical).hexdigest()
        GUARD.write_bytes(json.dumps(older, separators=(",", ":")).encode())
        token = startup("status")["revision"]
        startup("cancel", token, reject=True)
        assert run(AGENT, "vpn-guard", "apply") == "error"
        assert "b5_wireguard_hold" in run("nft", "list", "tables")
        startup("repair-guard", token, reject=True)
        GUARD.unlink()
        assert run(AGENT, "vpn-guard", "apply") == "error"
        assert "b5_wireguard_hold" in run("nft", "list", "tables")
        token = startup("status")["revision"]
        startup("cancel", token, reject=True)
        startup("repair-guard", "initial", reject=True)
        startup("repair-guard", token)
        assert GUARD.read_bytes() == (STATE/"saved-guard").read_bytes()
        (STATE/"saved-guard").unlink()
    assert run(AGENT, "vpn-guard", "apply") == expected
    assert "b5_wireguard_hold" not in run("nft", "list", "tables")
    topology(ports)
    edge = run("nft", "-s", "list", *EDGE)
    if phase == "negative":
        negative(role, ports)
        return
    with ExitStack() as stack:
        (client_peer if role == "client" else server_peer)(stack, phase == "setup")
        if phase == "setup":
            enable(role)
        elif phase == "off":
            report("off", None, "restore")
            verify(role, False)
            if role == "client":
                assert change("unprotect", confirm_direct=True)["kill_switch"] == "off"
            assert run("nft", "-s", "list", *EDGE) == edge
            print("PASS", role, "off boot, no interface or permits, explicit test guard release")
            return
        else:
            assert startup("status")["reason"] == "awaiting_start"
            result = report("auto", role, "restore")
            verify(role, True)
            print("PASS", role, "auto after clean start, data path, attempts", result["attempts"])
        recheck(role, edge)
        if phase == "active":
            if (HERE/"await-stop").is_file():
                (HERE/"ready").touch(exist_ok=False)
                for _ in range(600):
                    if (HERE/"stop").exists():
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("no test stop signal")
            disable(role)
    print("PASS", phase, role)


if __name__ == "__main__":
    if not __debug__ or os.geteuid() or len(sys.argv) != 3:
        raise SystemExit("Require root and assertions")
    mode, stage = sys.argv[1:]
    assert mode in ("client", "server") and stage in ("setup", "active", "off", "negative")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    check(mode, stage)
