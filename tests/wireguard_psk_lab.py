"""WireGuard pair on the installed kernel. No link to the host network.

Run as root, with the installed agent, iproute2, nftables and wg. No VM
service restart, host rule change, permanent namespace or persistent key.
"""
import json
import os
from pathlib import Path
import resource
import subprocess as sp
import sys
import time
from contextlib import ExitStack

import wireguard_transport_lab
from tun_lab import run, ns, spawn
from transparent_lab import AGENT, LAB, WAN, LAN, DIRECT, CLIENT, CONTROL
from wireguard_client_lab import CLIENT6, CONTROL6, INSIDE, TARGETS, ROOT, profile

OTHER = "wg-control"
DNS = str(Path(__file__).with_name("wireguard_client_lab.py"))
STATE = ROOT.parent
SELECTED = dict(ipv4=CLIENT, ipv6=CLIENT6, mac="02:00:00:00:01:02", mode="kill")


def sandbox():
    # A fresh PID namespace ties every helper and network namespace to
    # the lifetime of this process. Refuse even a partially shared setup.
    assert os.getpid() == 1 and os.geteuid() == 0 and __debug__
    assert run("findmnt", "-no", "PROPAGATION", "/") == "private"
    assert [link["ifname"] for link in json.loads(run("ip", "-j", "link"))] == ["lo"]
    run("mount", "-t", "sysfs", "-o", "ro,nosuid,nodev,noexec", "sysfs", "/sys")
    assert set(os.listdir("/sys/class/net")) == {"lo"}
    for where in ("/run", str(STATE)):
        assert Path(where).resolve(strict=True) == Path(where)
        run("mount", "-t", "tmpfs", "-o", "mode=0700,nosuid,nodev,noexec,size=8m", "tmpfs", where)
        assert not os.listdir(where)
    Path("/run/lock").mkdir()
    Path("/run/lock/debian-router-install.lock").touch(mode=0o600)
    assert not ROOT.exists()
    return json.loads((Path(AGENT).resolve().parent / "roles.json").read_bytes())


def topology(roles):
    lan, wan = roles["lan"], roles["wan"]
    assert lan != wan
    for interface in (lan, wan):
        assert interface.isascii() and interface.replace("-", "").replace("_", "").isalnum()
    run("ip", "link", "set", "lo", "up")
    for space in (LAN, OTHER, WAN):
        run("ip", "netns", "add", space)
        ns(space, "ip", "link", "set", "lo", "up")
    run("ip", "link", "add", lan, "type", "bridge")
    run("ip", "link", "set", lan, "up")
    run("ip", "addr", "add", "192.0.2.1/24", "dev", lan)
    run("ip", "addr", "add", "2001:db8:64:1::1/64", "dev", lan, "nodad")
    for space, name, addr, v6 in [(LAN, "port1", CLIENT, CLIENT6), (OTHER, "port2", CONTROL, CONTROL6),
                                  (WAN, wan, "100.76.10.1", "2001:db8:77::1")]:
        run("ip", "link", "add", name, "type", "veth", "peer", "name", "peer", "netns", space)
        if space == WAN:
            run("ip", "addr", "add", DIRECT + "/24", "dev", name)
            run("ip", "addr", "add", "2001:db8:77::2/64", "dev", name, "nodad")
        else:
            run("ip", "link", "set", name, "master", lan)
        run("ip", "link", "set", name, "up")
        if space == LAN:
            ns(LAN, "ip", "link", "set", "peer", "address", SELECTED["mac"])
        ns(space, "ip", "link", "set", "peer", "up")
        ns(space, "ip", "addr", "add", addr + "/24", "dev", "peer")
        ns(space, "ip", "addr", "add", v6 + "/64", "dev", "peer", "nodad")
        if space != WAN:
            ns(space, "ip", "route", "add", "default", "via", "192.0.2.1")
            ns(space, "ip", "-6", "route", "add", "default", "via", "2001:db8:64:1::1")
    run("ip", "route", "add", "default", "via", "100.76.10.1")
    run("ip", "-6", "route", "add", "default", "via", "2001:db8:77::1")
    ns(WAN, "ip", "-6", "route", "add", "2001:db8:64:1::/64", "via", "2001:db8:77::2")
    for addr in TARGETS:
        ns(WAN, "ip", "addr", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")
    run("nft", "-f", "-", data=f"""table inet debian_router_edge {{
 set wan_devices {{ type ifname; elements = {{ "{wan}" }}; }}
 chain input {{ type filter hook input priority filter; policy accept;
   ct state established,related accept
   meta l4proto ipv6-icmp accept
   iifname @wan_devices counter drop
 }}
 chain forward {{ type filter hook forward priority filter; policy drop;
   iifname "{lan}" oifname "{wan}" accept
   iifname "{wan}" oifname "{lan}" ct state established,related accept
 }}
 chain nat {{ type nat hook postrouting priority srcnat; policy accept;
   oifname "{wan}" ip saddr 192.0.2.0/24 masquerade
 }}
}}
""")
    for path in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        Path("/proc/sys/net", path).write_text("1\n")


def set_config(name, data, space=None):
    prefix = ["ip", "netns", "exec", space] if space else []
    # wg can include a rejected line in stderr. Keep both streams private.
    proc = sp.run([*prefix, "wg", "setconf", name, "/dev/stdin"],
                  input=data.encode(), capture_output=True, timeout=10)
    assert proc.returncode == 0, "test interface configuration failed"


def key_pair(stack):
    server, client = run("wg", "genkey"), run("wg", "genkey")
    pub = run("wg", "pubkey", data=client+"\n")
    pub_server = run("wg", "pubkey", data=server+"\n")
    ns(WAN, "ip", "link", "add", "remote", "type", "wireguard")

    def configure(psk):
        # setconf replaces the peer so an earlier session cannot prove success.
        data = (f"[Interface]\nPrivateKey={server}\nListenPort=51828\n"
                f"[Peer]\nPublicKey={pub}\nAllowedIPs=10.77.0.2/32,fd77::2/128\n")
        if psk:
            data += "PresharedKey=" + psk + "\n"
        set_config("remote", data, WAN)

    configure(None)
    ns(WAN, "ip", "addr", "add", "10.77.0.1/24", "dev", "remote")
    ns(WAN, "ip", "addr", "add", "fd77::1/64", "dev", "remote", "nodad")
    ns(WAN, "ip", "link", "set", "remote", "up")
    children = [spawn(stack, WAN, sys.executable, "-B", DNS, "dns")]
    for addr in TARGETS:
        for proto in ("tcp", "udp"):
            for port in ("9108", "9109"):
                children.append(spawn(stack, WAN, sys.executable, "-B", LAB, "echo", addr, proto, port))
    time.sleep(.8)
    assert all(c.poll() is None for c in children)
    return configure, profile(client, pub_server), [server, client, pub, pub_server]


def traffic(expected):
    for space, sources, targets, port in [
        (LAN, [CLIENT, CLIENT6], expected, "9108"),
        (OTHER, [CONTROL, CONTROL6], [DIRECT, CONTROL6], "9109")
    ]:
        for src, dst, want in zip(sources, TARGETS, targets):
            for proto in ("tcp", "udp"):
                got = ns(space, sys.executable, "-B", LAB, "probe", dst, proto, port, src)
                assert got == want, (space, proto, dst, got, want)


def baseline():
    return [run("ip", family, *args) for family in ("-4", "-6") for args in
            [("rule",), ("route", "show", "default")]] + [run("nft", "-s", "list", "ruleset")]


def test_pair(stack):
    baseline_state = baseline()
    peer, cfg, secrets = key_pair(stack)
    old, new = run("wg", "genpsk"), run("wg", "genpsk")
    secrets.extend([old, new])

    def agent(action, *, reject=False, **kw):
        if action != "status" and "revision" not in kw:
            kw["revision"] = agent("status")["revision"]
        body = json.dumps(dict(action="client-"+action, **kw)).encode()
        proc = sp.run([AGENT, "vpn"], input=body, capture_output=True, timeout=16)
        assert not any(key.encode() in proc.stdout + proc.stderr for key in secrets)
        if reject:
            assert proc.returncode and not proc.stdout, action
            return
        assert proc.returncode == 0 and not proc.stderr, action
        return json.loads(proc.stdout)

    def verify(shared):
        assert agent("enable")["active"]
        assert agent("probe")["probe"] == "ok"
        traffic(INSIDE)
        state = agent("status")
        assert state["preshared_key_set"] == shared and state["active"] and not state["stale"]
        assert state["handshake_age_seconds"] is not None and state["rx"] and state["tx"]
        stopped = agent("disable")
        assert not stopped["active"]
        if state["profile"]["selected"]["mode"] == "kill":
            assert stopped["kill_switch"] == "blocked"
            assert agent("unprotect", confirm_direct=True)["kill_switch"] == "off"
        else:
            assert stopped["kill_switch"] == "off"

    def rotate(value):
        return agent("edit", psk_action="set", preshared_key=value, confirm_secret=True)

    direct = [DIRECT, CLIENT6]
    traffic(direct)
    initial = agent("status")
    first = agent("import", config=cfg, selection=SELECTED)
    assert not first["preshared_key_set"]
    verify(False)
    print("PASS unkeyed transport, selected and control TCP/UDP IPv4/IPv6")
    stored = rotate(old)
    assert stored["preshared_key_set"] and not stored["active"]
    peer(old)
    verify(True)
    selected = dict(SELECTED, mode="fallback")
    kept = agent("edit", psk_action="keep", preshared_key="", selection=selected)
    assert kept["profile"]["selected"] == selected and kept["preshared_key_set"]
    file = ROOT / kept["revision"]
    assert file.read_bytes() and file.stat().st_mode & 0o777 == 0o600 and file.stat().st_uid == 0
    assert json.loads(file.read_bytes())["Config"] == json.loads((ROOT / stored["revision"]).read_bytes())["Config"]
    verify(True)
    for fields in [dict(psk_action="remove"), dict(psk_action="set", preshared_key="********", confirm_secret=True),
                   dict(psk_action="set", preshared_key=new), dict(psk_action="keep", revision=stored["revision"])]:
        agent("edit", reject=True, **fields)
    assert kept == agent("status")
    assert agent("rollback") == stored
    print("PASS matching PSK, keep on selection edit, generation permissions, confirmation and revision")
    changed = rotate(new)
    assert changed["preshared_key_set"] and changed["revision"] != stored["revision"]
    ns(WAN, "nft", "-f", "-", data="""create table inet observe
add chain inet observe seen { type filter hook prerouting priority -200; policy accept; }
add rule inet observe seen iifname "peer" meta l4proto { tcp, udp } th dport { 53, 9108 } counter
""")
    assert agent("enable")["active"]
    assert agent("probe")["probe"] == "failed"
    traffic(["blocked", "blocked"])
    wrong = agent("status")
    assert wrong["preshared_key_set"] and wrong["handshake_age_seconds"] is None and not wrong["rx"]
    agent("edit", psk_action="remove", confirm_secret=True, reject=True)
    assert "counter packets 0 bytes 0" in ns(WAN, "nft", "list", "table", "inet", "observe")
    assert agent("disable")["kill_switch"] == "blocked"
    peer(new)
    verify(True)
    assert "counter packets 0 bytes 0" in ns(WAN, "nft", "list", "table", "inet", "observe")
    print("PASS wrong PSK blocked, direct control, zero direct selected probes, matched new pair")
    peer(old)
    assert agent("rollback") == stored
    verify(True)
    assert agent("enable")["active"]
    # Drift on the local interface must invalidate the active status.
    drift = cfg.replace("Address = 10.77.0.2/32, fd77::2/128\n", "").replace("DNS = 10.77.0.1\n", "")
    set_config("b5wgc", drift + "PresharedKey = " + new + "\n")
    assert agent("status")["stale"]
    agent("disable")
    removed = agent("edit", psk_action="remove", confirm_secret=True)
    assert not removed["preshared_key_set"]
    peer(None)
    verify(False)
    assert agent("rollback") == stored
    assert agent("rollback") == first
    assert agent("rollback") == initial
    traffic(direct)
    assert "counter packets 0 bytes 0" not in ns(WAN, "nft", "list", "table", "inet", "observe")
    assert not Path("/sys/class/net/b5wgc").exists() and baseline_state == baseline()
    print("PASS previous pair restored, kernel drift detected, explicit removal, direct positive control, original routes")
    wireguard_transport_lab.check(stack, agent, cfg, SELECTED, OTHER, traffic, baseline)


def main():
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["--child"]:
        topology(sandbox())
        with ExitStack() as stack:
            test_pair(stack)
    elif not sys.argv[1:]:
        assert os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-B", "-u", __file__, "--child"],
               timeout=150, check=True)
    else:
        raise SystemExit("Unexpected argument")


if __name__ == "__main__":
    main()
