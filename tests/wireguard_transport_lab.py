"""IPv4 and resolver matrix inside wireguard_psk_lab's private topology."""
from contextlib import ExitStack
from pathlib import Path
import re
import selectors
import socket
import subprocess as sp
import struct
import sys
import time

from transparent_lab import LAN, WAN, DIRECT, LAB, CLIENT, CONTROL
from tun_lab import run, ns, spawn
from wireguard_client_lab import TARGETS, INSIDE

RESOLVER = "10.77.0.53"
CONTROL_DNS = "10.77.0.54"
NAME = b"\x03lab\x04test\x00"
QUERY = struct.pack("!6H", 188, 0x100, 1, 0, 0, 0) + NAME + struct.pack("!HH", 1, 1)


def reply(data, tcp):
    # Both the agent NS probe and the client A query must retry over TCP.
    named = data[12:] == QUERY[12:]
    assert named or data[12:] == b"\0\0\2\0\1"
    answer = b""
    if tcp and named:
        answer = struct.pack("!3HIH", 0xc00c, 1, 1, 30, 4) + socket.inet_aton(TARGETS[0])
    return (data[:2] + struct.pack("!5H", 0x8180 if tcp else 0x8380, 1, int(bool(answer)), 0, 0)
            + data[12:] + answer)


def recv(sock):
    size, = struct.unpack("!H", sock.recv(2, socket.MSG_WAITALL))
    assert 12 <= size <= 512
    data = sock.recv(size, socket.MSG_WAITALL)
    assert len(data) == size
    return data


def send(sock, data):
    sock.sendall(struct.pack("!H", len(data)) + data)


def serve(address):
    expected = INSIDE[0] if address == RESOLVER else DIRECT
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, selectors.DefaultSelector() as sel:
        for sock in (udp, tcp):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, 53))
            sel.register(sock, selectors.EVENT_READ)
        tcp.listen()
        while True:
            for key, _ in sel.select():
                if key.fileobj == udp:
                    data, src = udp.recvfrom(512)
                    assert src[0] == expected
                    udp.sendto(reply(data, False), src)
                else:
                    conn, src = tcp.accept()
                    with conn:
                        assert src[0] == expected
                        conn.settimeout(2)
                        send(conn, reply(recv(conn), True))


def resolve(address):
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.settimeout(.75)
        udp.sendto(QUERY, (address, 53))
        try:
            data, src = udp.recvfrom(512)
        except TimeoutError:
            print("blocked")
            return
        assert src == (address, 53) and data == reply(QUERY, False)
    with socket.create_connection((address, 53), 2) as tcp:
        send(tcp, QUERY)
        data = recv(tcp)
        assert data == reply(QUERY, True)
        print(socket.inet_ntoa(data[-4:]))


def stream(port):
    with socket.socket(type=socket.SOCK_DGRAM) as v4, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6:
        while True:
            v4.sendto(b"test-v4", (TARGETS[0], port))
            v6.sendto(b"test-v6", (TARGETS[1], port + 2))
            time.sleep(.05)


def counters(space):
    raw = ns(space, "nft", "list", "table", "inet", "streams")
    return {name: int(n) for n, name in re.findall(r'counter packets (\d+) bytes \d+ comment "(\w+)"', raw)}


def observe():
    ns(WAN, "nft", "-f", "-", data="""create table inet streams
add chain inet streams seen { type filter hook prerouting priority -200; policy accept; }
add rule inet streams seen iifname "peer" tcp dport 9114 counter comment "existing"
add rule inet streams seen iifname "peer" udp dport 9110 counter comment "plain4"
add rule inet streams seen iifname "peer" udp dport 9112 counter comment "plain6"
add rule inet streams seen iifname "peer" udp dport 9111 counter comment "control4"
add rule inet streams seen iifname "peer" udp dport 9113 counter comment "control6"
add rule inet streams seen iifname "remote" udp dport 9110 counter comment "protected"
add rule inet streams seen iifname "peer" udp dport 51828 counter comment "outer"
add rule inet streams seen iifname "peer" ip daddr != 10.77.0.54 meta l4proto { tcp, udp } th dport { 53, 853, 9108 } counter comment "other_direct"
add rule inet streams seen iifname "peer" meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 853, 9108 } counter comment "other_direct6"
""")
    ns(LAN, "nft", "-f", "-", data="""create table inet streams
add chain inet streams sent { type filter hook output priority -200; policy accept; }
add rule inet streams sent udp dport 9110 counter comment "sent4"
add rule inet streams sent udp dport 9112 counter comment "sent6"
""")


def start_both(stack, other):
    return [spawn(stack, space, sys.executable, "-B", __file__, "stream", port)
            for space, port in [(LAN, "9110"), (other, "9111")]]


def sample(children, previous, phase):
    time.sleep(.7)
    assert all(c.poll() is None for c in children)
    now = {**counters(LAN), **counters(WAN)}
    delta = {key: n - previous[key] for key, n in now.items()}
    for key in ("sent4", "sent6", "control4", "control6"):
        assert delta[key] >= 5, (phase, key, delta)
    if phase == "direct":
        assert min(delta["plain4"], delta["plain6"]) >= 5
    else:
        assert delta["plain4"] == delta["plain6"] == delta["other_direct"] == delta["other_direct6"] == 0, (phase, delta)
        if phase == "up":
            assert min(delta["outer"], delta["protected"]) >= 5
        else:
            assert not delta["protected"]
    print("PASS", phase, delta, flush=True)
    return now


def lookup(space, address):
    return ns(space, sys.executable, "-B", __file__, "resolve", address)


def selected_by_name():
    dst = lookup(LAN, RESOLVER)
    assert dst == TARGETS[0]
    for proto in ("tcp", "udp"):
        assert ns(LAN, sys.executable, "-B", LAB, "probe", dst, proto, "9108", CLIENT) == INSIDE[0]


def serve_connection():
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((TARGETS[0], 9114))
        server.listen()
        conn, peer = server.accept()
        with conn:
            assert peer[0] == DIRECT
            while data := conn.recv(32):
                conn.sendall(data)


def connection():
    with socket.create_connection((TARGETS[0], 9114), 3) as sock:
        sock.sendall(b"before")
        assert sock.recv(6) == b"before"
        print("established", flush=True)
        assert input() == "check"
        sock.sendall(b"after")
        sock.settimeout(.75)
        try:
            sock.recv(5)
        except TimeoutError:
            print("blocked", flush=True)
            return
        raise AssertionError("existing connection still usable")


def existing_connection(stack, agent):
    server = spawn(stack, WAN, sys.executable, "-B", __file__, "tcp", "server")
    time.sleep(.3)
    with sp.Popen(["ip", "netns", "exec", LAN, sys.executable, "-B", __file__, "tcp", "client"],
                  text=True, stdin=sp.PIPE, stdout=sp.PIPE) as client:
        assert client.stdout.readline().strip() == "established"
        time.sleep(.2)
        direct = counters(WAN)["existing"]
        assert direct > 0
        guard = agent("protect")
        assert guard["kill_switch"] == "blocked" and not guard["active"]
        assert agent("protect") == guard
        client.stdin.write("check\n")
        client.stdin.flush()
        assert client.stdout.readline().strip() == "blocked"
        assert client.wait(4) == 0 and server.poll() is None
        assert counters(WAN)["existing"] == direct
        print("PASS established direct TCP stopped before tunnel creation")
        return guard


def address_change(other, original):
    # Keep both streams running. Replace the IPv4 source used by new sockets
    # and add an IPv6 that has never been in the selected address list.
    changed = "192.0.2.117"
    added = "2001:db8:64:1::117"
    ns(LAN, "ip", "addr", "add", changed + "/24", "dev", "peer")
    ns(LAN, "ip", "route", "replace", "default", "via", "192.0.2.1", "src", changed)
    ns(LAN, "ip", "addr", "add", added + "/64", "dev", "peer", "nodad")
    ns(LAN, "ip", "-6", "route", "replace", "default", "via", "2001:db8:64:1::1", "src", added)
    for src, dst in zip((changed, added), TARGETS):
        assert "src " + src in ns(LAN, "ip", "route", "get", dst)
        for proto in ("tcp", "udp"):
            assert ns(LAN, sys.executable, "-B", LAB, "probe", dst, proto, "9108", src) == "blocked"
    assert lookup(LAN, RESOLVER) == "blocked" and lookup(other, CONTROL_DNS) == TARGETS[0]
    for dst in ("192.0.2.1", "2001:db8:64:1::1", CONTROL):
        ns(LAN, "ping", "-n", "-c", "1", "-W", "2", dst)
    ns(LAN, "ip", "route", "replace", "default", "via", "192.0.2.1", "src", CLIENT)
    ns(LAN, "ip", "-6", "route", "replace", "default", "via", "2001:db8:64:1::1",
       "src", original["ipv6"])
    ns(LAN, "ip", "addr", "del", added + "/64", "dev", "peer")
    ns(LAN, "ip", "addr", "del", changed + "/24", "dev", "peer")
    print("PASS changed IPv4, extra IPv6, direct DNS denied, local LAN and router still reachable")


def outage(stack, children, agent, after, edge, selection, other, traffic):
    run("ip", "link", "set", "b5wgc", "down")
    assert agent("status")["stale"]
    after = sample(children, after, "link_down")
    # Replace the entire owner's edge table in one transaction during failure.
    run("nft", "-f", "-", data="destroy table inet debian_router_edge\n" + edge + "\n")
    assert agent("status")["stale"]
    after = sample(children, after, "edge_rebuilt")
    held = agent("disable")
    assert held["kill_switch"] == "blocked" and not held["active"] and not held["stale"]
    assert agent("disable") == held and not Path("/sys/class/net/b5wgc").exists()
    agent("fallback", confirm_direct=True, reject=True)
    agent("unprotect", reject=True)
    agent("unprotect", confirm_secret=True, reject=True)
    agent("rollback", reject=True)
    agent("edit", selection=dict(selection, mode="fallback"), psk_action="keep", reject=True)
    assert agent("status") == held
    address_change(other, selection)
    traffic(["blocked", "blocked"])
    sample(children, after, "stopped")
    # Do not release the guard while recovering the peer and DNS.
    ns(WAN, "ip", "link", "set", "remote", "up")
    ns(WAN, "ip", "addr", "replace", "fd77::1/64", "dev", "remote", "nodad")
    server = spawn(stack, WAN, sys.executable, "-B", __file__, "serve", RESOLVER)
    time.sleep(.4)
    start = time.monotonic()
    assert agent("enable", resolver=RESOLVER)["kill_switch"] == "tunnel_only"
    assert agent("probe")["probe"] == "ok" and server.poll() is None
    selected_by_name()
    seconds = time.monotonic() - start
    assert seconds < 60
    traffic([INSIDE[0], "blocked"])
    sample(children, {**counters(LAN), **counters(WAN)}, "up")
    agent("unprotect", confirm_direct=True, reject=True)
    assert agent("disable")["kill_switch"] == "blocked"
    agent("unprotect", confirm_direct=True, revision=held["revision"], reject=True)
    sample(children, {**counters(LAN), **counters(WAN)}, "stopped_again")
    print("PASS fresh protected TCP/UDP and DNS after outage, seconds", round(seconds, 3))


def check(stack, agent, cfg, selection, other, traffic, baseline):
    direct = baseline()
    previous = agent("status")
    observe()
    ns(WAN, "ip", "addr", "add", RESOLVER + "/32", "dev", "lo")
    ns(WAN, "ip", "addr", "add", CONTROL_DNS + "/32", "dev", "lo")
    dns, ordinary = [spawn(stack, WAN, sys.executable, "-B", __file__, "serve", addr)
                     for addr in [RESOLVER, CONTROL_DNS]]
    with ExitStack() as senders:
        start = {**counters(LAN), **counters(WAN)}
        sample(start_both(senders, other), start, "direct")
    assert lookup(other, CONTROL_DNS) == TARGETS[0]
    assert lookup(LAN, CONTROL_DNS) == TARGETS[0]
    traffic([DIRECT, selection["ipv6"]])
    time.sleep(.2)
    before = {**counters(LAN), **counters(WAN)}
    assert min(before["other_direct"], before["other_direct6"]) > 0
    v4 = cfg.replace(", fd77::2/128", "").replace(", ::/0", "").split("PersistentKeepalive")[0]
    implicit = v4.replace("DNS = 10.77.0.1\n", "")
    only4 = dict(selection)
    del only4["ipv6"]
    for bad in (v4.replace("100.76.10.1:", "192.0.2.10:"), v4.replace("10.77.0.2/", "192.0.2.18/")):
        agent("import", config=bad, selection=only4)
        agent("enable", reject=True)
        assert baseline() == direct and agent("rollback") == previous
    agent("import", config=v4, selection=selection)
    agent("enable", resolver=RESOLVER, reject=True)
    state = agent("enable")
    assert state["dns_source"] == "profile" and state["ipv6_policy"] == "blocked"
    assert agent("probe")["probe"] == "ok"
    traffic([INSIDE[0], "blocked"])
    assert lookup(other, CONTROL_DNS) == TARGETS[0]
    assert agent("disable")["kill_switch"] == "blocked"
    agent("unprotect", confirm_direct=True)
    assert agent("rollback") == previous and direct == baseline()
    print("PASS IPv4 with profile DNS, no keepalive, IPv6 blocked, direct control")

    agent("import", config=implicit, selection=dict(only4, mode="fallback"))
    state = agent("enable")
    assert state["dns_source"] == "none" and agent("probe")["probe"] == "not_configured"
    assert lookup(LAN, RESOLVER) == "blocked"
    agent("fallback", reject=True)
    traffic([INSIDE[0], "blocked"])
    agent("disable")
    assert agent("rollback") == previous and direct == baseline()
    print("PASS IPv4 without any resolver, addresses only, no implicit fallback")

    profile = agent("import", config=implicit, selection=only4)
    for choice in ("", "192.0.2.1", "192.0.2.88", DIRECT, "100.76.10.1", "127.0.0.1", "fd77::1"):
        agent("enable", resolver=choice, reject=True)
        assert agent("status") == profile and direct == baseline()
    guard = existing_connection(stack, agent)
    assert agent("status") == guard
    agent("enable", reject=True)
    assert agent("status") == guard
    state = agent("enable", resolver=RESOLVER)
    assert state["active"] and state["resolver"] == RESOLVER and state["dns_source"] == "selected"
    assert state["ipv6_policy"] == "blocked" and not state["profile"]["dns"]
    assert not run("ip", "-6", "rule", "show", "pref", "24160")
    assert "table 24160" not in run("ip", "-6", "route", "show", "table", "all")
    assert not run("ip", "-6", "addr", "show", "dev", "b5wgc", "scope", "global")
    assert "b5wgc" not in run("ip", "route", "get", "100.76.10.1")
    agent("enable", resolver=CONTROL_DNS, reject=True)
    assert agent("probe")["probe"] == "ok"
    selected_by_name()
    assert lookup(LAN, CONTROL_DNS) == "blocked"
    assert lookup(other, CONTROL_DNS) == TARGETS[0]
    traffic([INSIDE[0], "blocked"])
    assert dns.poll() is None
    dns.terminate()
    dns.wait(3)
    failed = agent("probe")
    assert failed["active"] and failed["handshake_age_seconds"] < 60 and failed["probe"] == "failed"
    traffic([INSIDE[0], "blocked"])
    assert lookup(other, CONTROL_DNS) == TARGETS[0]
    print("PASS DNS via UDP then TCP, name and IP, IPv4 only, independent DNS outage with fresh handshake")
    with ExitStack() as senders:
        children = start_both(senders, other)
        now = {**counters(LAN), **counters(WAN)}
        sample(children, now, "up")
        ns(WAN, "ip", "link", "set", "remote", "down")
        mark = {**counters(LAN), **counters(WAN)}
        assert agent("probe")["probe"] == "failed"
        traffic(["blocked", "blocked"])
        after = sample(children, mark, "peer_down")
        assert after["outer"] > mark["outer"]
        outage(stack, children, agent, after, direct[-1], selection, other, traffic)
    assert ordinary.poll() is None and lookup(other, CONTROL_DNS) == TARGETS[0]
    end = counters(WAN)
    for key in ("plain4", "plain6", "other_direct", "other_direct6"):
        assert before[key] == end[key], key
    # Permission applies solely to this isolated client after verified recovery.
    assert agent("unprotect", confirm_direct=True)["kill_switch"] == "off"
    assert agent("status") == profile
    assert agent("rollback") == previous and direct == baseline()
    assert not Path("/sys/class/net/b5wgc").exists()
    traffic([DIRECT, selection["ipv6"]])
    print("PASS independent continuous sources, zero selected direct packets, explicit teardown, restored routes")


if __name__ == "__main__":
    action, arg = sys.argv[1:]
    if action == "serve":
        serve(arg)
    elif action == "resolve":
        resolve(arg)
    elif action == "tcp":
        serve_connection() if arg == "server" else connection()
    elif action == "stream":
        stream(int(arg))
    else:
        raise SystemExit("unknown mode")
