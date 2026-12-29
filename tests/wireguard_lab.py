"""Private, disposable Debian 13 KVM with the release WAN and LAN fixtures."""
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

from tun_lab import run, ns, spawn
from transparent_lab import AGENT, LAN, WAN

ROOT = Path("/var/lib/debian-router-agent/vpn")
ENDPOINT = "100.76.10.100:51820"
SERVER = dict(address="10.73.0.1/24", endpoint=ENDPOINT)
ONE = dict(name="one", allowed_ip="10.73.0.2/32", zone="lan", target="192.0.2.100")
TWO = dict(name="two", allowed_ip="10.73.0.3/32", zone="wan", target="100.76.10.150")


def call(action, *, reject=False, raw=False, **fields):
    data = json.dumps(dict(action=action, **fields)).encode()
    # A busy installation or client guard lock is reported before execution.
    # Never accept contention as evidence of a negative case, or retry a
    # failed operation, a timeout, or any result that already contains data.
    for attempt in range(8):
        reply = sp.run([AGENT, "vpn"], input=data, capture_output=True, timeout=16)
        if not reply.returncode or reply.stdout or reply.stderr != b"vpn_busy\n":
            break
        if attempt == 7:
            raise AssertionError((action, "persistent contention"))
        time.sleep(.2)
    if reject:
        assert reply.returncode and not reply.stdout
        return
    if reply.returncode:
        raise AssertionError((action, reply.stderr[:90] if not raw else "export failed"))
    return reply.stdout if raw else json.loads(reply.stdout)


def change(action, **fields):
    return call(action, revision=call("status")["revision"], **fields)


def ping(net, addr, yes):
    result = sp.run(["ip", "netns", "exec", net, "ping", "-n", "-c1", "-W2", addr],
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=4)
    assert (result.returncode == 0) == yes, (net, addr, yes)


def wire(stack, net, profile):
    # Socket stays in the virtual WAN while the peer has a private FIB.
    name = "wg"+net[-1]
    run("ip", "netns", "add", net)
    stack.callback(run, "ip", "netns", "del", net)
    ns(WAN, "ip", "link", "add", name, "type", "wireguard")
    ns(WAN, "ip", "link", "set", name, "netns", net)
    text = profile.decode().splitlines()
    address = next(l.split(" = ")[1] for l in text if l.startswith("Address"))
    config = "\n".join(l for l in text if not l.startswith("Address"))+"\n"
    ns(net, "wg", "setconf", name, "/dev/stdin", data=config)
    ns(net, "ip", "addr", "add", address, "dev", name)
    ns(net, "ip", "link", "set", name, "up")
    ns(net, "ip", "route", "add", "default", "dev", name)
    return name


def reconnect(net, profile):
    # Rebuild the client session after server recreation. A revoked key
    # must also fail a fresh handshake, even with its original profile.
    name = "wg"+net[-1]
    pub = ns(net, "wg", "show", name, "peers")
    ns(net, "wg", "set", name, "peer", pub, "remove")
    config = "\n".join(l for l in profile.decode().splitlines() if not l.startswith("Address"))+"\n"
    ns(net, "wg", "setconf", name, "/dev/stdin", data=config)


def backup_check(secrets):
    code = """import json,socket,sys
s=socket.socket(socket.AF_UNIX)
s.connect("/run/debian-router-agent/agent.sock")
s.sendall(json.dumps({"operation":"backup-configs"}).encode()+b"\\n")
s.shutdown(socket.SHUT_WR)
sys.stdout.buffer.write(s.makefile("rb").read())"""
    for attempt in range(5):
        raw = sp.check_output(["setpriv", "--regid=debian-router-agent", "--clear-groups",
                               "python3", "-c", code], timeout=15)
        assert not any(key in raw for key in secrets)
        reply = json.loads(raw)
        if reply.get("error") != "snapshot_busy" or attempt == 4:
            break
        print("Retry busy read-only snapshot")
        time.sleep(.5)
    assert reply.get("status") == "ok" and not reply.get("error")
    entries = reply["backup_configs"]
    assert entries and all("/vpn/" not in x["name"] and "/vpn-client/" not in x["name"]
                           for x in entries)
    logs = sp.check_output(["journalctl", "--since=-10min", "-o", "cat"])
    for secret in secrets:
        assert secret not in logs and secret not in raw
        assert all(secret not in base64.b64decode(x["data"]) for x in entries)


def check():
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    assert not ROOT.exists()
    initial = call("status")
    assert initial["kernel"] and initial["wireguard_tools"] and not initial["active"]
    assert not ROOT.exists()
    before = run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    with ExitStack() as stack:
        run("ip", "-n", WAN, "addr", "add", TWO["target"]+"/32", "dev", "lo")
        stack.callback(run, "ip", "-n", WAN, "addr", "del", TWO["target"]+"/32", "dev", "lo")
        try:
            change("configure", server=SERVER)
            change("add", peer=ONE)
            change("add", peer=dict(TWO, allowed_ip=ONE["allowed_ip"]), reject=True)
            change("add", peer=dict(TWO, allowed_ip="10.73.0.0/24"), reject=True)
            call("add", revision="initial", peer=TWO, reject=True)
            change("add", peer=TWO, private_key=run("wg", "genkey"))
            change("export", name="one", reject=True)
            profiles = [change("export", name=n, confirm_secret=True, raw=True) for n in ("one", "two")]
            qr = change("qr", name="one", confirm_secret=True, raw=True)
            assert sp.check_output(["zbarimg", "-q", "--raw", "-"], input=qr,
                                   stderr=sp.DEVNULL).rstrip() == profiles[0].rstrip()
            private = json.loads((ROOT/"active").read_text())
            secrets = [s.encode() for s in [private["Key"], *private["Secrets"].values()]]
            assert not ROOT.stat().st_mode & 0o077 and not (ROOT/"active").stat().st_mode & 0o077
            assert not any(key in call("status", raw=True) for key in secrets)
            backup_check(secrets)
            assert "51820" not in run("ss", "-H", "-uan")
            print("PASS 107 protected keys, backup, journal, QR, stale and overlap rejected")
            active = change("enable")
            assert active["active"] and not active["stale"]
            clients = ["s107a", "s107b"]
            for net, profile, peer in zip(clients, profiles, [ONE, TWO]):
                dev = wire(stack, net, profile)
                ping(net, peer["target"], True)
                # A hostile client may widen its own route. Server ACLs still apply.
                pub = ns(net, "wg", "show", dev, "peers")
                ns(net, "wg", "set", dev, "peer", pub, "allowed-ips", "0.0.0.0/0")
                ping(net, "192.0.2.1", False)
                ping(net, TWO["target"] if peer==ONE else ONE["target"], False)
            assert all(p["handshake_unix"] and p["rx"] and p["tx"] for p in call("status")["peers"])
            print("PASS 107 two kernel peers, handshake, RX/TX, LAN/WAN separation, management denied")
            change("revoke", name="one")
            change("export", name="one", confirm_secret=True, reject=True)
            for net, profile in zip(clients, profiles):
                reconnect(net, profile)
            ping(clients[0], ONE["target"], False)
            ping(clients[1], TWO["target"], True)
            assert not change("disable")["active"]
            assert change("rollback")["revision"] == active["revision"].removesuffix("-active")
            assert change("enable")["active"]
            reconnect(clients[0], profiles[0])
            ping(clients[0], ONE["target"], True)
            run("systemctl", "restart", "debian-router-agent")
            for _ in range(40):
                if call("status")["stale"]:
                    break
                time.sleep(0.25)
            assert call("status")["stale"]
            change("export", name="one", confirm_secret=True, reject=True)
            reconnect(clients[0], profiles[0])
            ping(clients[0], ONE["target"], False)
            change("disable")
            assert change("enable")["active"]
            reconnect(clients[0], profiles[0])
            ping(clients[0], ONE["target"], True)
            print("PASS 107 agent restart invalidates edge permits, explicit reactivation")
            run("ip", "-4", "route", "del", "10.73.0.0/24", "dev", "b5wgs", "table", "24224")
            assert call("status")["stale"]
            ping(clients[0], ONE["target"], False)
            assert "oifname != \"b5wgs\" counter packets 0 " not in run(
                "nft", "list", "chain", "inet", "b5_vpn_server", "transit")
            change("disable")
            assert "51820" not in run("ss", "-H", "-uan")
            assert before == run("nft", "-s", "list", "table", "inet", "debian_router_edge")
            assert "b5_vpn_server" not in run("nft", "list", "tables")
            backup_check(secrets)
            print("PASS 107 revoked, restored prior generation and keys, closed UDP, edge intact")
        finally:
            status = call("status")
            if status["active"] or status["stale"]:
                change("disable")
            if ROOT.exists():
                assert not ROOT.is_symlink() and ROOT.stat().st_uid == 0
                ROOT.rename(Path("/root")/("vpn-107-"+str(os.getpid())))


if __name__ == "__main__":
    check()
