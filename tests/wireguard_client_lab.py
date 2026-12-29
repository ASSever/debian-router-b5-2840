"""Disposable B5 KVM only, never attach the peers to the production network."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

import transparent_lab as t
from tun_lab import run, ns, spawn
from wireguard_lab import backup_check, call

CLIENT6 = "2001:db8:64:1::100"
CONTROL6 = "2001:db8:64:1::101"
TARGETS = ["198.51.100.108", "2001:db8:99::108"]
INSIDE = ["10.77.0.2", "fd77::2"]
ROOT = Path("/var/lib/debian-router-agent/vpn-client")


def change(action, **kw):
    return call("client-"+action, revision=call("client-status")["revision"], **kw)


def profile(key, public):
    return f"""[Interface]
Address = 10.77.0.2/32, fd77::2/128
PrivateKey = {key}
DNS = 10.77.0.1
[Peer]
PublicKey = {public}
Endpoint = 100.76.10.1:51828
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""


def setup(stack):
    server, client = run("wg", "genkey"), run("wg", "genkey")
    pub = run("wg", "pubkey", data=client+"\n")
    ns(t.WAN, "ip", "link", "add", "lab108", "type", "wireguard")
    stack.callback(ns, t.WAN, "ip", "link", "del", "lab108")
    ns(t.WAN, "wg", "setconf", "lab108", "/dev/stdin", data=f"""[Interface]
PrivateKey = {server}
ListenPort = 51828
[Peer]
PublicKey = {pub}
AllowedIPs = 10.77.0.2/32, fd77::2/128
""")
    for addr in ["10.77.0.1/24", "fd77::1/64"]:
        ns(t.WAN, "ip", "addr", "add", addr, "dev", "lab108")
    ns(t.WAN, "ip", "link", "set", "lab108", "up")
    return profile(client, run("wg", "pubkey", data=server+"\n")), [k.encode() for k in (server, client)]


def dns():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("10.77.0.1", 53))
        while True:
            data, addr = sock.recvfrom(1024)
            if addr[0] == INSIDE[0]:
                sock.sendto(data[:2]+b"\x81\x80"+data[4:], addr)


def status():
    return call("client-status")


def check(compare=None):
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    assert not ROOT.exists() and not status()["active"]
    base = [run("ip", flag, "rule") for flag in ("-4", "-6")]
    default = run("ip", "route", "show", "default")
    resolv = Path("/etc/resolv.conf").read_bytes()
    edge = run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    mac = json.loads(run("ip", "-n", t.LAN, "-j", "link", "show", "peer"))[0]["address"]
    sel = dict(ipv4=t.CLIENT, ipv6=CLIENT6, mac=mac, mode="kill")
    with ExitStack() as stack:
        other = "b5-control-"+str(os.getpid())
        run("ip", "netns", "add", other)
        stack.callback(run, "ip", "netns", "del", other)
        ns(t.LAN,"ip","link","add","link","peer","name","control","netns",other,"type","macvlan","mode","bridge")
        ns(other,"ip","link","set","control","up")
        ns(other,"ip","addr","add",t.CONTROL+"/24","dev","control")
        ns(other,"ip","route","add","default","via","192.0.2.1")
        ns(other, "ip", "-6", "addr", "add", CONTROL6+"/64", "dev", "control", "nodad")
        ns(other, "ip", "-6", "route", "add", "default", "via", "2001:db8:64:1::1")
        for addr in TARGETS:
            cidr = addr+("/128" if ":" in addr else "/32")
            ns(t.WAN, "ip", "addr", "add", cidr, "dev", "lo")
            stack.callback(ns, t.WAN, "ip", "addr", "del", cidr, "dev", "lo")
            for proto in ["tcp", "udp"]:
                for port in ("9108", "9109"):
                    spawn(stack, t.WAN, sys.executable, t.LAB, "echo", addr, proto, port)
        config, secrets = setup(stack)
        resolver = spawn(stack, t.WAN, sys.executable, __file__, "dns")
        time.sleep(.6)

        def traffic(expected):
            if compare is not None:
                compare(sel, other, expected)
            for src, dst, want in zip([t.CLIENT, CLIENT6], TARGETS, expected):
                for proto in ["tcp", "udp"]:
                    got = t.packet(src, dst, proto, 9108)
                    assert got == want, (src, dst, proto, got, want)
            # Keep control packets off the selected client's WAN leak counter.
            for src, dst, want in zip([t.CONTROL, CONTROL6], TARGETS, [t.DIRECT, CONTROL6]):
                for proto in ["tcp", "udp"]:
                    assert ns(other, sys.executable, t.LAB, "probe", dst, proto, "9109", src) == want
            assert run("ip", "route", "show", "default") == default

        try:
            direct = [t.DIRECT, CLIENT6]
            traffic(direct)
            for x in ["PostUp = id", "PreDown = true", "[Peer]", "Table = 100", "DNS = ::1"]:
                change("import", config=config+x, selection=sel, reject=True)
            assert not ROOT.exists()
            first = change("import", config=config, selection=sel)
            assert first["profile"]["selected"] == sel and not first["active"]
            assert not any(key in call("client-status", raw=True) for key in secrets)
            backup_check(secrets)
            run("ip", "-6", "rule", "add", "pref", "24160", "lookup", "main")
            try:
                change("enable", reject=True)
            finally:
                run("ip", "-6", "rule", "del", "pref", "24160", "lookup", "main")
            print("PASS 108 import, secrets and rule conflict")
            assert change("enable")["active"]
            t.request(t.POLICY, "preview", reject=True)
            assert change("probe")["probe"] == "ok"
            traffic(INSIDE)
            assert status()["handshake_age_seconds"] is not None and status()["rx"] and status()["tx"]
            print("PASS 108 dual-stack VPN TCP/UDP, control direct, no TUN overlap, DNS and handshake")
            resolver.terminate()
            resolver.wait(4)
            assert change("probe")["probe"] == "failed"
            traffic(INSIDE)
            dns_start = time.monotonic()
            resolver = spawn(stack, t.WAN, sys.executable, __file__, "dns")
            time.sleep(.4)
            assert change("probe")["probe"] == "ok"
            print("DNS reconnect seconds", round(time.monotonic() - dns_start, 3))
            assert time.monotonic() - dns_start < 60
            ns(t.WAN, "ip", "link", "set", "lab108", "down")
            assert change("probe")["probe"] == "failed"
            change("fallback", reject=True)
            traffic(["blocked", "blocked"])
            vpn_start = time.monotonic()
            ns(t.WAN, "ip", "link", "set", "lab108", "up")
            ns(t.WAN, "ip", "addr", "replace", "fd77::1/64", "dev", "lab108", "nodad")
            change("disable")
            assert not Path("/sys/class/net/b5wgc").exists()
            change("enable")
            assert change("probe")["probe"] == "ok"
            traffic(INSIDE)
            print("VPN reconnect seconds", round(time.monotonic() - vpn_start, 3))
            assert time.monotonic() - vpn_start < 60
            print("PASS 108 resolver outage, peer outage, explicit reconnect")
            # Observe the synthetic service ports and profile DNS separately.
            # The router itself can query its WAN gateway even when idle.
            ns(t.WAN, "nft", "-f", "-", data=f"""create table inet leak108
add chain inet leak108 count_in {{ type filter hook prerouting priority -200; policy accept; }}
add rule inet leak108 count_in iifname "peer" ip daddr {TARGETS[0]} meta l4proto {{ tcp, udp }} th dport 9108 counter
add rule inet leak108 count_in iifname "peer" ip6 daddr {TARGETS[1]} meta l4proto {{ tcp, udp }} th dport 9108 counter
add rule inet leak108 count_in iifname "peer" ip daddr 10.77.0.1 meta l4proto {{ tcp, udp }} th dport 53 counter
""")
            stack.callback(ns, t.WAN, "nft", "delete", "table", "inet", "leak108")

            def assert_direct(expected):
                ns(t.LAN, sys.executable, "-c",
                   "import socket; socket.socket(type=socket.SOCK_DGRAM).sendto("
                   "bytes.fromhex('0100010000010000000000000000020001'), ('10.77.0.1',53))")
                time.sleep(.15)
                rows = json.loads(ns(t.WAN, "nft", "-j", "list", "table", "inet", "leak108"))["nftables"]
                counts = [expr["counter"]["packets"] for row in rows
                          for expr in row.get("rule", {}).get("expr", []) if "counter" in expr]
                assert len(counts) == 3 and all((n > 0) == expected for n in counts), counts
                print("WAN direct IPv4, IPv6, profile DNS", counts)

            run("ip", "-4", "route", "del", "default", "table", "24160", "dev", "b5wgc")
            assert status()["stale"]
            assert t.packet(t.CLIENT, TARGETS[0], "udp", 9108) == "blocked"
            run("ip", "link", "set", "b5wgc", "down")
            assert status()["stale"]
            traffic(["blocked", "blocked"])
            assert_direct(False)
            assert change("disable")["kill_switch"] == "blocked"
            traffic(["blocked", "blocked"])
            assert_direct(False)
            assert change("enable")["active"]
            assert change("probe")["probe"] == "ok"
            traffic(INSIDE)
            assert change("disable")["kill_switch"] == "blocked"
            change("unprotect", reject=True)
            assert change("unprotect", confirm_direct=True)["kill_switch"] == "off"
            traffic(direct)
            assert_direct(True)
            print("PASS 108 WAN leak counter zero on lost route and link, positive control after separate release")
            change("import", config=config, selection=dict(sel, mode="fallback"))
            change("enable")
            change("fallback", confirm_direct=True, reject=True)
            resolver.terminate()
            resolver.wait(4)
            change("fallback", reject=True)
            assert not change("fallback", confirm_direct=True)["active"]
            traffic(direct)
            assert change("rollback")["revision"] == first["revision"]
            change("enable")
            run("systemctl", "restart", "debian-router-agent")
            for _ in range(40):
                if status()["stale"]:
                    break
                time.sleep(.25)
            assert status()["stale"]
            assert t.packet(t.CLIENT, TARGETS[0], "udp", 9108) == "blocked"
            assert change("disable")["kill_switch"] == "blocked"
            traffic(["blocked", "blocked"])
            assert change("enable")["active"]
            traffic(INSIDE)
            assert change("disable")["kill_switch"] == "blocked"
            assert change("unprotect", confirm_direct=True)["kill_switch"] == "off"
            traffic(direct)
            assert [run("ip", f, "rule") for f in ("-4", "-6")] == base
            assert Path("/etc/resolv.conf").read_bytes() == resolv
            assert run("nft", "-s", "list", "table", "inet", "debian_router_edge") == edge
            for flag in ("-4", "-6"):
                assert "table 24160 " not in run("ip", flag, "route", "show", "table", "all")
            backup_check(secrets)
            print("PASS 108 kill, opt-in fallback, restart, rollback, rules, DNS and edge restored")
        finally:
            if status()["active"] or status()["stale"]:
                change("disable")
            # A failed run keeps the deny and its owner for isolated recovery.
            if ROOT.exists() and status()["kill_switch"] == "off":
                assert not ROOT.is_symlink() and ROOT.stat().st_uid == 0
                ROOT.rename(Path("/root")/("vpn-108-"+str(os.getpid())))


if __name__ == "__main__":
    dns() if sys.argv[1:] == ["dns"] else check()
