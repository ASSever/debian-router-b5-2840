#!/usr/bin/env python3
"""Exercise the isolated foundation executor in a disposable two-link KVM.

Requires a separate WAN observer, stage67 LAN and WAN peers, the private
fixture directory, routed IPv6 and DHCP WAN. Stops services in offline mode.
Only reboot mode leaves a pending operation for an external guest reboot.
"""
import argparse
import copy
import grp
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import time

from portable_http_vm import CURRENT, session

ACTIVE = Path("/var/lib/debian-router-coordinator.pending")
WAN = Path("/etc/systemd/network/10-wan.network")
LAN = WAN.with_name("20-lan.network")
PREFIX = [str(CURRENT / "router-api"), "config-rehearsal", "foundation"]
CLIENT = ["ip", "netns", "exec", "stage67-lan"]
BASE = "192.0.2"
ALT = "198.51.100"
PRIVATE = Path("/var/lib/stage67-private")
RECEIPT = PRIVATE / "foundation-reboot"
BRIDGE = {"members": ["lan"], "stp": False}


def access():
    files = [WAN, LAN, ACTIVE.parent / "debian-router-agent/lan-dnsmasq.conf",
             ACTIVE.parent / "debian-router-agent/lan-nftables.conf"]
    files.append(ACTIVE.parent / "debian-router-agent/network-transaction.json")
    data = {}
    for path in files:
        assert not path.is_symlink() and path.is_file()
        st = path.stat()
        assert st.st_uid == 0 and st.st_nlink == 1
        data[path.name] = [st.st_uid, st.st_gid, st.st_mode & 0o7777]
    return data


def mixed_groups():
    agent = grp.getgrnam("debian-router-agent").gr_gid
    assert agent != 0
    before = access()
    assert before[WAN.name][1] == 0
    assert all(row[1] == agent for key, row in before.items() if key != WAN.name)
    return before


def check_access():
    assert access() == ORIGINAL_ACCESS, "profile ownership or permissions changed"


def run(*args):
    p = sp.run(args, capture_output=True, timeout=40)
    if p.returncode:
        raise RuntimeError("fixture command failed", str(args[0]), p.returncode)
    return p.stdout.strip()


def call(*args, body=None, reject=False, prefix=(), retry_busy=False):
    for _ in range(20):
        p = sp.run([*prefix, *PREFIX, *args], input=json.dumps(body).encode() if body else b"",
                   capture_output=True, timeout=100)
        if p.returncode != 75 or (reject and args[0] == "apply" and not prefix and not retry_busy):
            break
        time.sleep(0.25)
    if reject:
        assert p.returncode != 0
        if prefix:
            assert p.returncode != 75, "busy before reaching injected failure"
        return p.stderr
    if p.returncode:
        raise RuntimeError("executor failed", args[0], p.returncode)
    return json.loads(p.stdout)


def current():
    return call("inspect")["request"]


def start(request):
    pre = call("preview", body=request)
    key = pre["id_prefix"] + secrets.token_hex(8)
    args = ["apply", key, pre["revision"]]
    now = time.monotonic()
    status = call(*args, body=request)
    assert status["stage"] == "waiting" and call(*args, body=request) == status
    unit = "debian-router-trial-" + key
    run("systemd-analyze", "verify", unit + ".timer", unit + ".service")
    assert run("systemctl", "is-active", unit + ".timer") == b"active"
    check_access()
    print("waiting", pre["owners"], round(time.monotonic() - now, 2), flush=True)
    return key


def clean(key, expected, stage):
    assert call("status", key)["stage"] == stage
    assert not ACTIVE.exists() and not Path("/var/lib/debian-router-foundation/scratch").exists()
    assert not Path("/etc/systemd/system/debian-router-trial-" + key + ".service").exists()
    assert b"debian_router_move_" not in run("nft", "list", "tables")
    check_access()
    assert current() == expected
    run("python3", "-I", CURRENT / "management_guard.py", "verify")


def probe(prefix=BASE, device="enp2s0", dual=True, forward=True, wan="enp1s0"):
    gw, address = prefix + ".1", prefix + ".100"
    old = (BASE if prefix == ALT else ALT) + ".100/24"
    if old.encode() in run(*CLIENT, "ip", "-4", "-o", "address", "show", "dev", "peer"):
        run(*CLIENT, "ip", "address", "del", old, "dev", "peer")
    hook = PRIVATE / "lease-hook"
    if prefix == ALT:
        temporary = PRIVATE / "foundation-lease"
        with temporary.open("x") as f:
            f.write(hook.read_text().replace(BASE, ALT))
        temporary.chmod(0o700)
        hook = temporary
    try:
        assert b"PASS" in run(*CLIENT, "udhcpc", "-f", "-q", "-n", "-t", "4", "-i", "peer", "-s", hook)
    finally:
        if prefix == ALT:
            hook.unlink()
    for transport in ("+tcp", "+notcp"):
        assert run(*CLIENT, "dig", transport, "+short", "+tries=1", "+time=3", "@" + gw,
                   "router.home.arpa", "A") == gw.encode()
    run(*CLIENT, "curl", "--noproxy", "*", "--retry", "4", "--retry-connrefused", "--retry-delay", "1",
        "-sfS", "--max-time", "4", "--cacert", PRIVATE / "lan.crt", "--resolve", "router.home.arpa:8443:" + gw,
        "https://router.home.arpa:8443/", "-o", "/dev/null")
    for name in ("19-router-lan-bridge.netdev", "19-router-lan-member-enp2s0.network"):
        path = LAN.with_name(name)
        if device == "br-router-lan":
            st = path.lstat()
            assert path.is_file() and not path.is_symlink() and st.st_nlink == 1
            assert st.st_uid == 0 and st.st_gid == 0 and st.st_mode & 0o7777 == 0o644
        else:
            assert not os.path.lexists(path)
    assert gw.encode() in run(*CLIENT, "ip", "-4", "route", "show", "default")
    assert gw.encode() in run("ip", "-4", "-o", "address", "show", "dev", device)
    if forward:
        path = run("ip", "-4", "route", "get", "100.76.10.1", "from", address, "iif", device)
        assert b"dev " + wan.encode() + b" " in path and b"table 24224" in path
        if dual:
            run(PRIVATE / "check-data-plane.sh", "100.76.10.100")
        else:
            run(*CLIENT, "python3", "-c", """
import socket
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(4)
        s.connect(("100.76.10.1", 18064))
        if kind == socket.SOCK_DGRAM:
            s.sendall(b"stage67")
        assert s.recv(64) == b"100.76.10.100"
""")
    else:
        assert b"24224:" not in run("ip", "-4", "rule")
        assert Path("/proc/sys/net/ipv4/conf", device, "forwarding").read_text().strip() == "0"
        run(*CLIENT, "python3", "-c", """
import socket
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(1)
        try:
            s.connect(("100.76.10.1", 18064))
            if kind == socket.SOCK_DGRAM:
                s.sendall(b"stage67")
            assert not s.recv(64)
        except OSError:
            pass
""")
    run("python3", "-I", CURRENT / "management_guard.py", "verify")
    print("PASS DHCP, DNS both transports, TLS, routes", device, "forwarding", forward, "dual", dual)


def confirm(key, target, prefix=BASE):
    proof = dict(gateway=prefix + ".1", trusted_https=True)
    assert call("confirm", key, body=proof)["stage"] == "confirmed"
    assert call("recover", key)["stage"] == "confirmed"
    clean(key, target, "confirmed")


def static(request):
    target = copy.deepcopy(request)
    target["candidate"]["sections"]["wan"] = dict(
        port_ref="wan", mode="static",
        static=dict(address="100.76.10.100/24", gateway="100.76.10.1", dns=["100.76.10.1"]))
    return target


def subnet(request):
    target = copy.deepcopy(request)
    target["candidate"]["sections"]["lan"].update(
        address=ALT + ".1/24", pool_start=ALT + ".100", pool_end=ALT + ".100")
    return target


def wan_transition(first):
    # Watch only the disposable uplink's ARP sender addresses. A neighbour
    # lookup right after networkd drops the lease reproduces the race.
    watcher = """
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("peer", 0))
s.settimeout(0.1)
print("ready", flush=True)
import select
seen = bad = 0
while not select.select([sys.stdin], [], [], 0)[0]:
    try:
        frame = s.recv(64)
    except TimeoutError:
        continue
    if len(frame) < 42 or frame[6:12] != bytes.fromhex(sys.argv[1]):
        continue
    sender = socket.inet_ntoa(frame[28:32])
    bad += sender not in ("0.0.0.0", "100.76.10.100")
    seen += sender == "100.76.10.100" and frame[20:22] == bytes((0, 1))
print(seen, bad, flush=True)
"""
    mac = Path("/sys/class/net/enp1s0/address").read_text().strip().replace(":", "")
    peer = ["ip", "netns", "exec", "stage67-wan", "python3", "-I", "-c", watcher, mac]
    with sp.Popen(peer, stdin=sp.PIPE, stdout=sp.PIPE) as capture:
        try:
            assert capture.stdout.readline().strip() == b"ready"
            with sp.Popen(["ip", "-4", "monitor", "address", "dev", "enp1s0"], stdout=sp.PIPE) as events:
                try:
                    with sp.Popen(["sh", "-ec", 'read -r event; case "$event" in Deleted*) ;; *) exit 1;; esac; '
                                   'ip neigh add 100.76.10.1 dev enp1s0 use 2>/dev/null || '
                                   'ip neigh change 100.76.10.1 dev enp1s0 use'], stdin=events.stdout) as kick:
                        try:
                            key = start(first)
                            assert kick.wait(timeout=2) == 0
                        finally:
                            if kick.poll() is None:
                                kick.kill()
                finally:
                    events.terminate()
            probe()
        finally:
            result = capture.communicate(input=b"stop", timeout=5)[0]
    assert capture.returncode == 0
    observed, foreign = map(int, result.split())
    assert observed > 0 and not foreign, (observed, foreign)
    print("PASS external WAN ARP sources", observed, foreign)
    return key


def absent_gateway(base):
    target = static(base)
    target["candidate"]["sections"]["wan"]["static"]["gateway"] = "100.76.10.254"
    pre = call("preview", body=target)
    key = pre["id_prefix"] + secrets.token_hex(8)
    before = WAN.read_bytes()
    rejection = call("apply", key, pre["revision"], body=target, reject=True, retry_busy=True)
    assert b"uplink or routing not ready" in rejection, rejection[:100]
    clean(key, base, "rolled-back")
    assert before == WAN.read_bytes()
    probe()
    print("PASS unavailable gateway rolled back before waiting")


def cycle(base):
    probe()
    bad = copy.deepcopy(base)
    bad["ports"]["lan_device_id"] = bad["ports"]["wan_device_id"]
    assert b"role_" in call("preview", body=bad, reject=True)
    bad = static(base)
    bad["candidate"]["sections"]["wan"]["static"].update(address="192.0.2.3/24", gateway="192.0.2.2")
    call("preview", body=bad, reject=True)
    bad = copy.deepcopy(base)
    bad["candidate"]["sections"]["network"]["bridge"] = BRIDGE
    assert b"bridge" in call("preview", body=bad, reject=True)
    pre = call("preview", body=static(base))
    call("apply", pre["id_prefix"] + secrets.token_hex(8), "0" * 64, body=static(base), reject=True)
    assert not ACTIVE.exists() and current() == base
    first = static(base)
    key = wan_transition(first)
    confirm(key, first)
    both = subnet(base)
    key = start(both)
    probe(ALT)
    assert call("confirm", key, body=dict(gateway=BASE + ".1", trusted_https=True))["stage"] == "rolled-back"
    clean(key, first, "rolled-back")
    probe()
    key = start(both)
    probe(ALT)
    confirm(key, both, ALT)
    key = start(base)
    probe()
    confirm(key, base)
    print("PASS static, DHCP and subnet, lost new login, unchanged export")


def routing(config):
    q = session(PRIVATE)
    try:
        path = "/api/network/routing"
        before = json.loads(q("GET", path)[1])["config"]
        tx = json.loads(q("PUT", path, json.dumps(config).encode(), expected=(202,))[1])
        for _ in range(20):
            if not config["ipv6"] or json.loads(q("GET", path)[1])["ipv6_active"]:
                break
            time.sleep(0.5)
        q("POST", "/api/network/firewall/confirm", json.dumps({"transaction_id": tx["transaction_id"]}).encode())
        return before
    finally:
        q("DELETE", "/api/auth/session", expected=(204,))


def bridge(base):
    old = routing({"routes": [], "ipv6": None})
    assert old["ipv6"] and not old["routes"]
    direct = current()
    target = copy.deepcopy(direct)
    target["candidate"]["sections"]["network"]["bridge"] = BRIDGE.copy()
    key = start(target)
    probe(device="br-router-lan", dual=False)
    confirm(key, target)
    vlan = copy.deepcopy(target)
    vlan["candidate"]["sections"]["network"]["bridge"]["vlan"] = {
        "segments": [dict(vid=10, role="guest", address="198.18.10.1/24",
                          pool_start="198.18.10.100", pool_end="198.18.10.101")],
        "ports": [dict(name="lan", pvid=1, tagged=[10])]}
    assert call("preview", body=vlan)["owners"] == ["lan"]
    run("ip", "link", "add", "router-lan.10", "type", "dummy")
    try:
        assert b"vlan_conflict" in call("preview", body=vlan, reject=True)
    finally:
        run("ip", "link", "del", "router-lan.10")
    call("preview", body=direct, reject=True)
    key = start(dict(direct, remove_bridge=True))
    probe(dual=False)
    confirm(key, direct)
    run(CURRENT / "router-agent", "disable-firewall")
    idle = current()
    swapped = copy.deepcopy(idle)
    ports = idle["ports"]
    swapped["ports"] = dict(wan=ports["lan"], lan=ports["wan"],
                            wan_device_id=ports["lan_device_id"], lan_device_id=ports["wan_device_id"])
    pre = call("preview", body=swapped)
    assert pre["stage"] == "exchange-preview"
    assert b"disconnect_wan_and_lan" in call("exchange", pre["revision"], body=swapped, reject=True)
    isolated = copy.deepcopy(idle)
    isolated["candidate"]["sections"]["network"]["bridge"] = BRIDGE.copy()
    probe(dual=False, forward=False)
    key = start(isolated)
    probe(device="br-router-lan", dual=False, forward=False)
    deadline = call("status", key)["deadline_us"] / 1e6
    while ACTIVE.exists() and time.monotonic() < deadline + 60:
        time.sleep(0.25)
    assert not ACTIVE.exists() and time.monotonic() >= deadline
    print("bridge timer overhead", round(time.monotonic() - deadline, 2))
    clean(key, idle, "rolled-back")
    probe(dual=False, forward=False)
    q = session(PRIVATE)
    try:
        path = "/api/network/firewall"
        tx = json.loads(q("POST", path, b"{}", expected=(202,))[1])
        q("POST", path + "/confirm", json.dumps({"transaction_id": tx["transaction_id"]}).encode())
    finally:
        q("DELETE", "/api/auth/session", expected=(204,))
    routing(old)
    run(*CLIENT, "ip", "-6", "route", "replace", "2001:db8:64:2::/64", "via",
        "2001:db8:64:1::1", "dev", "peer", "src", "2001:db8:64:1::100")
    # This last transition belongs to the legacy routing fixture. Wait
    # for address assignment and record any delayed client response.
    for attempt in range(10):
        paths = [json.loads(run("ip", "-j", "-6", "address", "show", "dev", dev))[0]["addr_info"]
                 for dev in ("enp1s0", "enp2s0")]
        assert not any(a.get("dadfailed") for group in paths for a in group)
        if all(any(a.get("scope") == "global" and not a.get("tentative") for a in group) for group in paths):
            break
        time.sleep(0.5)
    else:
        raise AssertionError("restored IPv6 addresses not ready")
    print("IPv6 fixture address waits", attempt)
    probe()
    assert current() == base
    print("PASS occupied VLAN, connected swap refused, bridge with and without forwarding")


def readonly_units():
    return ["unshare", "--mount", "--propagation", "private", "sh", "-ec",
            'mount --bind "$1" "$1"; mount -o remount,bind,ro "$1"; shift; exec "$@"',
            "--", "/etc/systemd/system"]


def faults(base):
    absent_gateway(base)
    before = (WAN.read_bytes(), LAN.read_bytes())
    both = subnet(static(base))
    original_mode = LAN.stat().st_mode & 0o7777
    try:
        LAN.chmod(original_mode | 0o020)
        call("preview", body=both, reject=True)
        assert not ACTIVE.exists() and before == (WAN.read_bytes(), LAN.read_bytes())
    finally:
        LAN.chmod(original_mode)
    pre = call("preview", body=both)
    key = pre["id_prefix"] + secrets.token_hex(8)
    rejection = call("apply", key, pre["revision"], body=both, reject=True, prefix=readonly_units())
    assert b"recovery required" in rejection, rejection[:140]
    assert call("status", key)["stage"] == "arming" and before == (WAN.read_bytes(), LAN.read_bytes())
    call("cancel", key)
    clean(key, base, "rolled-back")
    pre = call("preview", body=both)
    key = pre["id_prefix"] + secrets.token_hex(8)
    for attempt in range(8):
        with sp.Popen([*PREFIX, "apply", key, pre["revision"]], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as p:
            p.stdin.write(json.dumps(both).encode())
            p.stdin.close()
            deadline = time.monotonic() + 15
            while p.poll() is None and time.monotonic() < deadline and WAN.read_bytes() == before[0]:
                time.sleep(0.002)
            # Retry a refused lock only before the transaction exists. A
            # missed interruption or a changed profile must fail this test.
            if p.poll() == 75:
                assert not ACTIVE.exists() and before == (WAN.read_bytes(), LAN.read_bytes())
                print("busy before interruption", attempt + 1)
                time.sleep(0.25)
                continue
            assert p.returncode is None, ("apply stopped before interruption", p.returncode)
            p.kill()
            assert p.wait(timeout=10) == -9
            break
    else:
        raise AssertionError("no interruption reached")
    assert WAN.read_bytes() != before[0] and LAN.read_bytes() == before[1]
    assert call("status", key)["stage"] == "applying"
    tables = run("nft", "list", "tables").splitlines()
    for family in ("arp", "inet"):
        assert f"table {family} debian_router_move_{key}".encode() in tables
    call("cancel", key)
    clean(key, base, "rolled-back")
    assert before == (WAN.read_bytes(), LAN.read_bytes())
    probe()
    target = subnet(base)
    key = start(target)
    probe(ALT)
    call("confirm", key, body=dict(gateway=ALT + ".1", trusted_https=True), reject=True, prefix=readonly_units())
    assert ACTIVE.exists()
    assert call("recover", key)["stage"] == "confirmed"
    clean(key, target, "confirmed")
    key = start(base)
    probe()
    confirm(key, base)
    print("PASS interrupted before profiles, between WAN/LAN, after durable confirmation")


def main():
    global ORIGINAL_ACCESS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=["cycle", "bridge", "faults", "offline", "reboot", "check"])
    args = parser.parse_args()
    if not __debug__ or os.geteuid() or os.uname().nodename != "b5-step96" or run("systemd-detect-virt") != b"kvm":
        raise RuntimeError("disposable KVM only")
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    assert not PRIVATE.is_symlink() and not PRIVATE.stat().st_uid and not PRIVATE.stat().st_mode & 0o077
    assert (PRIVATE / "fixture-admin").is_file()
    ORIGINAL_ACCESS = mixed_groups()
    if args.mode == "check":
        key, boot, base, old_access = json.loads(RECEIPT.read_bytes())
        assert ORIGINAL_ACCESS == old_access
        assert boot != Path("/proc/sys/kernel/random/boot_id").read_text()
        clean(key, base, "rolled-back")
        state = json.loads(Path("/var/lib/debian-router-agent/firewall.json").read_bytes())
        assert state["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert all(state["interfaces"][d]["forwarding"] == "0" for d in ("enp1s0", "enp2s0"))
        probe()
        RECEIPT.unlink()
        print("PASS boot recovery")
        return
    assert not ACTIVE.exists() and not RECEIPT.exists()
    base = current()
    assert base["candidate"]["sections"]["wan"]["mode"] == "dhcp"
    assert base["candidate"]["sections"]["lan"]["address"] == BASE + ".1/24"
    if args.mode in ("cycle", "bridge", "faults"):
        return {"cycle": cycle, "bridge": bridge, "faults": faults}[args.mode](base)
    probe()
    key = start(subnet(static(base)))
    probe(ALT)
    if args.mode == "reboot":
        with RECEIPT.open("x") as f:
            json.dump([key, Path("/proc/sys/kernel/random/boot_id").read_text(), base, ORIGINAL_ACCESS], f)
        print("PASS prepared for guest reboot")
        return
    deadline = call("status", key)["deadline_us"] / 1e6
    run("systemctl", "stop", "debian-router-api", "debian-router-agent")
    while ACTIVE.exists() and time.monotonic() < deadline + 60:
        time.sleep(0.25)
    assert not ACTIVE.exists()
    print("timer overhead", round(time.monotonic() - deadline, 2))
    clean(key, base, "rolled-back")
    run("systemctl", "start", "debian-router-agent", "debian-router-api")
    probe()
    print("PASS recovery independent of API and agent")


if __name__ == "__main__":
    main()
