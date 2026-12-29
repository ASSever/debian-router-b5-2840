"""Inner part of the boot test. Run only on a private pair of isolated links.

The deployment harness creates a new network namespace and bind-mounts the
dedicated test state over the agent directory. No management or host links.
The other end is tests/wireguard_boot_observer.py, outside the reboot domain.
"""
import json
import os
from pathlib import Path
import resource
import subprocess as sp
import sys
import time

from transparent_lab import AGENT
from wireguard_client_lab import change, status, profile
from wireguard_psk_lab import SELECTED, set_config
from tun_lab import run, ns

POLICY = Path("/var/lib/debian-router-agent/vpn-guard.json")
ROOT = Path(AGENT).resolve().parent
SERVER = "peer190"
WAN, LAN = "enp1s0", "enp2s0"
FAR = "02:00:00:00:02:99"


def ip(*args):
    return run("ip", *args)


def peer(*args):
    return ns(SERVER, "ip", *args)


def event(name):
    print(name, "at monotonic_ns", time.monotonic_ns(), flush=True)


def route(fn, dev):
    for gateway, family in [("100.76.10.99", "-4"), ("2001:db8:77::99", "-6")]:
        fn("neigh", "replace", gateway, "lladdr", FAR, "nud", "permanent", "dev", dev)
        fn(family, "route", "add", "default", "via", gateway, "dev", dev)


def wan():
    ip("link", "set", WAN, "address", "02:00:00:00:02:01")
    ip("link", "add", "inner", "type", "veth", "peer", "name", "outer", "netns", SERVER)
    for name in ("inner", "out190"):
        ip("link", "set", name, "master", WAN)
        ip("link", "set", name, "up")
    run("bridge", "fdb", "replace", FAR, "dev", "out190", "master", "static")
    ip("link", "set", WAN, "up")
    ip("addr", "add", "100.76.10.100/24", "dev", WAN)
    ip("addr", "add", "2001:db8:77::2/64", "dev", WAN, "nodad")
    route(ip, WAN)
    peer("link", "set", "lo", "up")
    peer("link", "set", "outer", "address", "02:00:00:00:02:02")
    peer("link", "set", "outer", "up")
    peer("addr", "add", "100.76.10.1/24", "dev", "outer")
    peer("addr", "add", "2001:db8:77::1/64", "dev", "outer", "nodad")
    route(peer, "outer")
    for path in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        ns(SERVER, "sysctl", "-q", "-w", "net/" + path + "=1")
    event("WAN-ready")


def lan():
    ip("link", "set", LAN, "address", "02:00:00:00:01:01")
    ip("addr", "add", "192.0.2.1/24", "dev", LAN)
    ip("addr", "add", "2001:db8:64:1::1/64", "dev", LAN, "nodad")
    for n in range(2):
        for addr in [f"192.0.2.{100+n}", f"2001:db8:64:1::{100+n}"]:
            ip("neigh", "replace", addr, "lladdr", f"02:00:00:00:01:0{n+2}",
               "nud", "permanent", "dev", LAN)
    ip("link", "set", LAN, "up")
    event("LAN-ready")


def setup(order):
    assert set(os.listdir("/sys/class/net")) == {"lo", "in190", "out190"}
    assert all("UP" not in link["flags"] for link in json.loads(ip("-j", "link", "show")))
    roles = json.loads((ROOT / "roles.json").read_bytes())
    assert (roles["wan"], roles["lan"], roles["management"]) == (WAN, LAN, "wlp3s0")
    ip("link", "add", WAN, "type", "bridge", "stp_state", "0", "mcast_snooping", "0")
    ip("link", "set", "in190", "name", LAN)
    # Same entry point as the persistent systemd boot gate, before bringing up
    # either routed interface. The temporary management NIC has no uplink.
    ip("link", "add", "wlp3s0", "type", "dummy")
    ip("link", "set", "lo", "up")
    gate = run(sys.executable, "-I", ROOT / "management_guard.py", "apply")
    print(gate, flush=True)
    state = "waiting" if order != "baseline" else "off"
    assert run(AGENT, "vpn-guard", "verify") == state
    if state == "waiting":
        assert POLICY.is_file() and "b5_wireguard_guard" in run("nft", "list", "tables")
    event("guard-" + state)
    run("nft", "-f", "-", data=f"""table inet debian_router_edge {{
 set wan_devices {{ type ifname; elements = {{ "{WAN}" }}; }}
 chain input {{ type filter hook input priority filter; policy accept;
   ct state established,related accept
   meta l4proto ipv6-icmp accept
   iifname "{WAN}" ip saddr 100.76.10.99 icmp type echo-request accept
   iifname @wan_devices counter drop
 }}
 chain forward {{ type filter hook forward priority filter; policy drop;
   iifname "{LAN}" oifname "{WAN}" accept
   iifname "{WAN}" oifname "{LAN}" ct state established,related accept
 }}
 chain nat {{ type nat hook postrouting priority srcnat; policy accept;
   oifname "{WAN}" ip saddr 192.0.2.0/24 masquerade
 }}
}}
""")
    for path in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        Path("/proc/sys/net", path).write_text("1\n")
    event("forwarding")
    first, second = (lan, wan) if order == "lan" else (wan, lan)
    first()
    time.sleep(2)
    second()
    if order != "baseline":
        assert run(AGENT, "vpn-guard", "verify") == "waiting"


def provision():
    assert not POLICY.exists() and not Path("peer.conf").exists()
    assert status()["revision"] == "initial"
    server, client, psk = [run("wg", "genkey") for _ in range(3)]
    public = run("wg", "pubkey", data=client+"\n")
    remote = run("wg", "pubkey", data=server+"\n")
    cfg = profile(client, remote).replace("[Peer]\n", f"[Peer]\nPresharedKey = {psk}\n")
    with Path("peer.conf").open("x") as f:
        f.write(f"[Interface]\nPrivateKey={server}\nListenPort=51828\n"
                f"[Peer]\nPublicKey={public}\nAllowedIPs=10.77.0.2/32,fd77::2/128\nPresharedKey={psk}\n")
    change("import", config=cfg, selection=SELECTED)
    assert change("protect")["kill_switch"] == "blocked"
    assert run(AGENT, "vpn-guard", "verify") == "waiting"
    event("protected")


def peer_up():
    peer("link", "add", "remote", "type", "wireguard")
    set_config("remote", Path("peer.conf").read_text(), SERVER)
    peer("addr", "add", "10.77.0.1/24", "dev", "remote")
    peer("addr", "add", "fd77::1/64", "dev", "remote", "nodad")
    peer("link", "set", "remote", "up")
    event("peer-ready")


def act(action):
    if action in ("baseline", "wan", "lan"):
        setup(action)
    elif action == "arm":
        provision()
    elif action == "protect":
        assert status()["profile"]["selected"] == SELECTED
        assert change("protect")["kill_switch"] == "blocked"
        event("protected")
    elif action == "up":
        assert status()["kill_switch"] == "blocked"
        peer_up()
        assert change("enable")["active"]
        assert run(AGENT, "vpn-guard", "verify") == "ready"
        event("tunnel-ready")
    elif action in ("auto", "restore-auto", "restore-off"):
        from wireguard_startup_lab import report, startup
        if action == "auto":
            token = report("once", "client")["revision"]
            startup("client-auto", token, status()["revision"])
        elif action == "restore-auto":
            assert startup("status")["reason"] == "awaiting_start"
            peer_up()
        if action == "restore-off":
            report("off", None, "restore")
            assert run(AGENT, "vpn-guard", "verify") == "waiting"
            assert not Path("/sys/class/net/b5wgc").exists()
            assert "b5_vpn_client" not in run("nft", "-s", "list", "ruleset")
            assert "24160" not in run("ip", "-4", "rule")+run("ip", "-6", "rule")
            event("off-protected")
        else:
            report("auto", "client", "restore")
            assert run(AGENT, "vpn-guard", "verify") == "ready"
            idx = Path("/sys/class/net/b5wgc/ifindex").read_bytes()
            report("auto", "client", "restore")
            assert Path("/sys/class/net/b5wgc/ifindex").read_bytes() == idx
            assert status()["kill_switch"] == "tunnel_only"
            event("auto-ready")
    elif action == "probe":
        assert status()["active"] and change("probe")["probe"] == "ok"
        event("dns-ok")
    elif action == "fail":
        peer("link", "del", "remote")
        assert change("probe")["probe"] == "failed"
        assert status()["kill_switch"] == "tunnel_only"
        event("peer-failed")
    elif action == "stop":
        assert change("disable")["kill_switch"] == "blocked"
        assert run(AGENT, "vpn-guard", "verify") == "waiting"
        event("stopped-protected")
    elif action == "release":
        assert not status()["active"] and status()["kill_switch"] == "blocked"
        assert change("unprotect", confirm_direct=True)["kill_switch"] == "off"
        assert not POLICY.exists() and run(AGENT, "vpn-guard", "verify") == "off"
        event("test-release")
    elif action == "read":
        st = status()
        print(run(AGENT, "vpn-guard", "verify"), st["active"], st["kill_switch"],
              st["stale"], st.get("handshake_age_seconds"), st["rx"], st["tx"])
    else:
        raise ValueError("unknown step")


if __name__ == "__main__":
    if not __debug__ or os.geteuid() or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise SystemExit("Require isolated router namespace")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    assert os.path.samefile("state", POLICY.parent)
    assert os.path.samefile("/run/netns/router190", "/proc/self/ns/net")
    assert not os.path.samefile("/run/netns/peer190", "/proc/self/ns/net")
    act(sys.argv[1])
