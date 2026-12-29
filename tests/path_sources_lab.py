"""Exercise the installed agent on private, disposable Debian 13 links only."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import resource
import signal
import socket
import subprocess as sp
import sys
import time

from tun_lab import run, ns, spawn, echo, socket_for, TARGET, WAN

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
LEASES = Path("/run/leases")
PORT = 9261
A, B, C = ("02:00:00:00:00:0" + str(i) for i in (1, 2, 3))
KEYS = ["blue/" + A, "blue/" + B]
BASE = """table inet b5_sources {
 set allow4 { type ifname . ether_addr . ipv4_addr; flags timeout; }
 set allow6 { type ifname . ether_addr . ipv6_addr; flags timeout; }
 set generation { type mark; elements = { 0 }; }
 counter accepted { }
 counter denied { }
 chain forward { type filter hook forward priority -10; policy drop;
  iifname "exit" ct state established,related accept
  oifname "exit" meta l4proto { tcp, udp } iifname . ether saddr . ip saddr @allow4 counter name accepted accept
  oifname "exit" meta l4proto { tcp, udp } iifname . ether saddr . ip6 saddr @allow6 counter name accepted accept
  counter name denied drop
 }
}
"""
OBSERVER = """table inet witness {
 counter arrived { }
 chain input { type filter hook input priority filter; policy accept;
   tcp flags & (syn | ack) == syn tcp dport 9261 counter name arrived
   udp dport 9261 counter name arrived
 }
}
"""


def wait_for(predicate):
    for _ in range(90):
        if result := predicate():
            return result
        time.sleep(.05)
    raise RuntimeError("Timed out waiting for isolated fixture")


def sandbox():
    assert os.getpid() == 1 and os.geteuid() == 0 and __debug__
    assert run("findmnt", "-no", "PROPAGATION", "/") == "private"
    assert [i["ifname"] for i in json.loads(run("ip", "-j", "link"))] == ["lo"]
    run("mount", "-t", "sysfs", "-o", "ro,nosuid,nodev,noexec", "sysfs", "/sys")
    assert set(os.listdir("/sys/class/net")) == {"lo"}
    run("mount", "-t", "tmpfs", "-o", "mode=0700,nosuid,nodev,noexec,size=8m", "tmpfs", "/run")
    assert not os.listdir("/run")
    if Path("/etc/netns").exists():
        run("mount", "-t", "tmpfs", "-o", "ro,nosuid,nodev,noexec,size=1m", "tmpfs", "/etc/netns")
    run("ip", "link", "set", "lo", "up")
    for zone, v4, v6 in [("blue", "192.0.2.1", "2001:db8:1::1"),
                         ("red", "203.0.113.1", "2001:db8:3::1")]:
        run("ip", "link", "add", zone, "type", "bridge")
        run("ip", "link", "set", zone, "up")
        run("ip", "addr", "add", v4 + "/24", "dev", zone)
        run("ip", "addr", "add", v6 + "/64", "dev", zone, "nodad")
    for client, port, mac in [("a", "a0", A), ("b", "b0", B), ("c", "c0", A), ("server", "exit", "")]:
        run("ip", "netns", "add", client)
        ns(client, "ip", "link", "set", "lo", "up")
        run("ip", "link", "add", port, "type", "veth", "peer", "name", "peer", "netns", client)
        if mac:
            run("ip", "link", "set", port, "master", "red" if client == "c" else "blue")
            ns(client, "ip", "link", "set", "peer", "address", mac)
        run("ip", "link", "set", port, "up")
        ns(client, "ip", "link", "set", "peer", "up")
    for addr in WAN:
        run("ip", "addr", "add", *address(addr), "dev", "exit")
    configure("server", TARGET, WAN)
    run("nft", "-f", "-", data=BASE)
    ns("server", "nft", "-f", "-", data=OBSERVER)
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")


def address(addr):
    return [addr + "/64", "nodad"] if ":" in addr else [addr + "/24"]


def configure(client, addresses, via):
    for addr, gateway in zip(addresses, via, strict=True):
        ns(client, "ip", "addr", "add", *address(addr), "dev", "peer")
        ns(client, "ip", "route", "add", "default", "via", gateway)


def leases():
    rows = [line.split() for line in LEASES.read_text().splitlines()]
    return {row[1]: (row[2], int(row[0])) for row in rows if len(row) == 5}


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=4)


def dhcp(stack, client, mac, requested):
    proc = sp.Popen(["ip", "netns", "exec", client, "busybox", "udhcpc", "-f", "-i", "peer",
                     "-s", "/bin/true", "-n", "-t", "3", "-R", "-r", requested],
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    stack.callback(stop, proc)
    ip, end = wait_for(lambda: leases().get(mac))
    assert ip == requested and end > time.time() and proc.poll() is None
    pair = [ip, "2001:db8:1::" + ip.split(".")[-1]]
    configure(client, pair, ["192.0.2.1", "2001:db8:1::1"])
    return proc, pair


def observe(zone, mac, pair, *, leased=True):
    records = []
    for ip in pair:
        run("ip", "neigh", "flush", "to", ip, "dev", zone)
        run("ping", "-c", "1", "-W", "2", "-I", zone, ip)
        item, = json.loads(run("ip", "-j", "neigh", "show", "to", ip, "dev", zone))
        assert item["lladdr"] == mac and "REACHABLE" in item["state"], (ip, item)
        seen = int(time.time())
        origin, end = ("ndp" if ":" in ip else "arp"), seen + 50
        if leased and zone == "blue" and ":" not in ip:
            assigned, end = leases()[mac]
            assert assigned == ip and end > seen
            origin = "reserved-dhcp" if mac == B else "dhcp"
        records.append(dict(key=zone + "/" + mac, ip=ip, origin=origin, seen=seen, until=end))
    return records


def rule(priority, source, target="open"):
    return dict(id=f"r{priority}", source=source, zone="lan", priority=priority,
                protocol="any", destination="*", profile=target)


def example():
    return dict(packet=dict(zone="lan", source="192.0.2.100", mac=A, destination=TARGET[0],
                            protocol="tcp", port=PORT), local=[], guards=[], occupied=[], routes=[], forwarding=True,
                profiles=[dict(id="open", kind="direct", ready=True, ipv6=True),
                          dict(id="deny", kind="block", ready=True, ipv6=True)],
                sources=dict(generation=1, ingress="blue", at=int(time.time()), complete=True,
                             observations=[], groups=[dict(id="family", name="Family", members=KEYS.copy())]),
                rules=[rule(10, "group:family")])


def forecast(snap):
    return json.loads(run(AGENT, "path-simulate", data=json.dumps(snap)))


def installed():
    rows = json.loads(run("nft", "-j", "list", "set", "inet", "b5_sources", "generation"))["nftables"]
    return next(row["set"].get("elem", []) for row in rows if "set" in row)


def apply(snap, interrupt=False):
    m = snap["sources"]
    m.update(at=int(time.time()), generation=m["generation"] + 1)
    batch = run(AGENT, "path-source-batch", data=json.dumps(snap)) + "\n"
    old = installed()
    assert old == [m["generation"] - 1]
    run("nft", "-c", "-f", "-", data=batch)
    assert installed() == old
    if interrupt:
        bad = batch + "flush set inet b5_sources absent\n"
        assert sp.run(["nft", "-f", "-"], input=bad, text=True, stderr=sp.DEVNULL).returncode != 0
        assert installed() == old
        m["generation"] -= 1
        return
    run("nft", "-f", "-", data=batch)
    assert installed() == [m["generation"]]
    # Simulate a delayed writer after a lost response. Check the real
    # generation before retry. Even a forced stale batch cannot flush it.
    assert sp.run(["nft", "-f", "-"], input=batch, text=True, stderr=sp.DEVNULL).returncode != 0
    assert installed() == [m["generation"]]


def counter(name, table="b5_sources"):
    if name == "arrived":
        raw = ns("server", "nft", "-j", "list", "counter", "inet", "witness", name)
    else:
        raw = run("nft", "-j", "list", "counter", "inet", table, name)
    return next(row["counter"]["packets"] for row in json.loads(raw)["nftables"] if "counter" in row)


def probe(ip, proto, src):
    with socket_for(ip, proto) as sock:
        sock.settimeout(.27)
        sock.bind((src, 0))
        try:
            sock.connect((ip, PORT))
            sock.send(b"controlled")
            print(sock.recv(96).decode())
        except TimeoutError:
            print("blocked")


def check(snap, client, mac, pair, allowed, reason, compare=True, targets=TARGET, table="b5_sources"):
    before = [counter(key, table) for key in ("accepted", "denied", "arrived")]
    for src, dst in zip(pair, targets, strict=True):
        for proto in ("tcp", "udp"):
            snap["packet"].update(source=src, mac=mac, destination=dst, protocol=proto)
            if compare:
                result = forecast(snap)
                assert result["valid"] and result["reason"] == reason, result["reason"]
                assert result["path"] == ("direct" if allowed else "block")
            value = ns(client, sys.executable, "-B", __file__, "probe", dst, proto, src)
            assert value == (src if allowed else "blocked"), (client, proto, dst, value)
    sent, dropped, received = [counter(key, table) - old for key, old in zip(("accepted", "denied", "arrived"), before)]
    assert (received, dropped) == ((4, 0) if allowed else (0, 4))
    assert sent >= 4 if allowed else sent == 0
    print("flows", client, int(time.time()), reason, "TCP/UDP v4+v6", received, "/4", "denied", dropped,
          "source" if allowed else "blocked", pair if allowed else "")

def exercise(stack):
    daemon = sp.Popen(["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts",
                       "--no-resolv", "--bind-interfaces", "--interface=blue", "--except-interface=lo",
                       "--port=0", "--dhcp-authoritative", "--dhcp-leasefile=" + str(LEASES),
                       "--user=root", "--group=root", "--dhcp-range=192.0.2.100,192.0.2.101,255.255.255.0,5m",
                       "--dhcp-host=" + B + ",192.0.2.40", "--pid-file=/run/lab-dnsmasq.pid"])
    stack.callback(stop, daemon)
    wait_for(LEASES.exists)
    for dst in TARGET:
        for proto in ("udp", "tcp"):
            spawn(stack, "server", sys.executable, "-B", __file__, "echo", dst, proto)
    agent, a = dhcp(stack, "a", A, "192.0.2.100")
    _, b = dhcp(stack, "b", B, "192.0.2.40")
    red = ["203.0.113.20", "2001:db8:3::20"]
    configure("c", red, ["203.0.113.1", "2001:db8:3::1"])
    snap = example()
    m = snap["sources"]
    m["generation"] = 0
    group = m["groups"][0]

    def refresh():
        m["observations"] = observe("blue", A, a) + observe("blue", B, b) + observe("red", A, red)

    refresh()
    # Record the baseline restrictions before creating the test group.
    group["members"] = []
    snap["rules"].append(rule(20, "device:" + KEYS[1]))
    apply(snap)
    check(snap, "a", A, a, False, "no_match")
    check(snap, "b", B, b, True, "selected")
    group["members"] = KEYS.copy()
    snap["rules"] = snap["rules"][:1]
    apply(snap, interrupt=True)
    check(snap, "a", A, a, False, "unchanged", False)
    apply(snap)
    check(snap, "a", A, a, True, "selected")
    check(snap, "b", B, b, True, "selected")
    before = forecast(snap)["source"]["groups"]
    assert before[0]["active"] == KEYS
    previous = leases()[A][1]
    time.sleep(1.05)
    agent.send_signal(signal.SIGUSR1)
    wait_for(lambda: leases()[A][1] > previous)
    refresh()
    apply(snap)
    assert forecast(snap)["source"]["groups"] == before
    check(snap, "a", A, a, True, "selected")
    check(snap, "b", B, b, True, "selected")
    print("PASS DHCPACK renewal, reserved and dynamic, same membership and decisions")
    # Same MAC in another ingress. A device exception never transfers the group.
    m["ingress"] = "red"
    apply(snap)
    check(snap, "c", A, red, False, "no_match")
    snap["rules"].append(rule(2, "device:red/" + A))
    apply(snap)
    check(snap, "c", A, red, True, "selected")
    assert forecast(snap)["rule"] == "r2"
    m["ingress"] = "blue"
    group["name"] = "Renamed"
    snap["rules"][-1] = rule(1, "device:" + KEYS[0], "deny")
    apply(snap)
    check(snap, "a", A, a, False, "deny")
    assert forecast(snap)["source"]["matches"] == ["r1", "r10"]
    check(snap, "b", B, b, True, "selected")
    snap["rules"].pop()
    group["members"].remove(KEYS[0])
    apply(snap)
    check(snap, "a", A, a, False, "no_match")
    check(snap, "b", B, b, True, "selected")
    group["members"] = KEYS.copy()
    # A missing lease file must close even a wildcard fallback.
    LEASES.rename("/run/hidden")
    m["complete"] = LEASES.is_file()
    snap["rules"].append(rule(50, "*"))
    apply(snap)
    check(snap, "a", A, a, False, "sources_unavailable")
    check(snap, "b", B, b, False, "sources_unavailable")
    Path("/run/hidden").rename(LEASES)
    m["complete"] = True
    snap["rules"].pop()
    refresh()
    apply(snap)
    check(snap, "a", A, a, True, "selected")
    print("PASS isolated zones, exception, removal, missing leases and recovery")
    # No release of the original identity to the new holder of the IPv4.
    stop(agent)
    wait_for(lambda: A not in leases())
    ns("a", "ip", "addr", "flush", "dev", "peer", "scope", "global")
    ns("a", "ip", "link", "set", "peer", "down")
    ns("c", "ip", "addr", "flush", "dev", "peer", "scope", "global")
    ns("c", "ip", "link", "set", "peer", "down")
    ns("c", "ip", "link", "set", "peer", "address", C)
    run("ip", "link", "set", "c0", "master", "blue")
    ns("c", "ip", "link", "set", "peer", "up")
    _, c = dhcp(stack, "c", C, a[0])
    check(snap, "c", C, c, False, "source_mismatch")
    run("ip", "neigh", "flush", "dev", "blue")
    m["observations"] = observe("blue", B, b) + observe("blue", C, c)
    apply(snap)
    assert forecast(snap)["source"]["groups"][0]["inactive"] == [KEYS[0]]
    check(snap, "c", C, c, False, "no_match")
    ns("a", "ip", "link", "set", "peer", "up")
    _, a = dhcp(stack, "a", A, "192.0.2.101")
    m["observations"] += observe("blue", A, a)
    apply(snap)
    check(snap, "a", A, a, True, "selected")
    check(snap, "c", C, c, False, "no_match")
    print("PASS released lease reassigned, offline member rejoined with new address")
    # A stalled observer cannot retain access. The nft set expires on its own.
    for o in m["observations"]:
        if o["key"] == KEYS[0]:
            o["until"] = int(time.time()) + 3
    apply(snap)
    time.sleep(3.1)
    m["at"] = int(time.time())
    check(snap, "a", A, a, False, "unknown_source")
    check(snap, "b", B, b, True, "selected")
    # Rebuild the previous map using current observations, never old grants.
    group["members"] = []
    snap["rules"] = [rule(20, "device:" + KEYS[1])]
    m["groups"] = []
    m["observations"] = observe("blue", A, a) + observe("blue", B, b) + observe("blue", C, c)
    apply(snap)
    check(snap, "a", A, a, False, "no_match")
    check(snap, "b", B, b, True, "selected")
    check(snap, "c", C, c, False, "no_match")
    print("PASS expiry, previous restrictions, generation", installed(),
          "arrived", counter("arrived"), "blocked", counter("denied"))


def api_test():
    from regression_lab import guard, authenticated
    guard()
    q = authenticated()
    snap = example()
    m = snap["sources"]
    try:
        for index in range(2):
            stamp = int(time.time())
            snap["packet"]["source"] = f"192.0.2.{100 + index}"
            m.update(generation=index + 1, at=stamp, observations=[
                dict(key=KEYS[0], ip=snap["packet"]["source"], origin="dhcp", seen=stamp, until=stamp + 120)])
            decision = forecast(snap)
            assert decision["path"] == "direct"
            assert q("/api/network/path/simulate", 200, "POST", snap) == decision
        m["complete"] = False
        assert q("/api/network/path/simulate", 200, "POST", snap)["reason"] == "sources_unavailable"
        m["extra"] = True
        q("/api/network/path/simulate", 400, "POST", snap)
        print("PASS API/agent group, new IP, unavailable and unknown fields")
    finally:
        q("/api/auth/session", 204, "DELETE")


def main():
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    args = sys.argv[1:]
    if args == ["--child"]:
        sandbox()
        with ExitStack() as stack:
            exercise(stack)
    elif not args:
        assert os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-B", "-u", __file__, "--child"],
               timeout=150, check=True)
    elif args == ["api"]:
        api_test()
    elif args[0] == "probe":
        probe(*args[1:])
    elif args[0] == "echo":
        echo(*args[1:], PORT)
    else:
        raise SystemExit("Unexpected argument")


if __name__ == "__main__":
    main()
