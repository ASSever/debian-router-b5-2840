"""Root-only, disposable twin-exit health probes with independent receivers."""
from contextlib import ExitStack
from copy import deepcopy
import ipaddress
import json
import os
import re
import resource
import selectors
import socket
import ssl
import struct
import subprocess as sp
import sys
import time

import independent_paths_lab as pair
from managed_proxy_lab import ROOT
from tun_lab import ns, spawn, socket_for

SPACES = dict(wg=pair.wg.WAN, proxy=pair.REMOTE, plain=pair.OUT)
CMD = ["ip", "netns", "exec", pair.MIDDLE, pair.AGENT, "path-health"]
EVENTS = ROOT / "seen"
MODE = ROOT / "mode"


def dns(query, target, peer, negative):
    qtype = 28 if ":" in target else 1
    assert query[12:] == b"\x05proxy\x03lab\x04test\x00" + struct.pack("!HH", qtype, 1)
    reply = query[:2] + struct.pack("!5H", 0x8403 if negative else 0x8400, 1, int(not negative), 0, 1) + query[12:]

    def rr(kind, data):
        return b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 0, len(data)) + data
    if not negative:
        reply += rr(qtype, ipaddress.ip_address(target).packed)
    return reply + rr(16, bytes([len(peer)]) + peer.encode())


def serve(profile):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT/"cert", ROOT/"key")
    wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    wrong.load_cert_chain(ROOT/"foreign", ROOT/"foreign-key")
    selector = selectors.DefaultSelector()
    for i, addr in enumerate(pair.X):
        for service, port in [("dns", 9202), ("tls", 9201), ("echo", 9201), ("wan", 9203)]:
            if service == "wan" and profile != "plain":
                continue
            sock = socket_for(addr, "tcp" if service == "tls" else "udp")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((addr, port))
            if service == "tls":
                sock.listen(3)
            selector.register(sock, selectors.EVENT_READ, (i, addr, service))
    (ROOT/profile).touch()
    while True:
        for key, _ in selector.select():
            i, addr, service = key.data
            sock = key.fileobj
            if service == "tls":
                conn, remote = sock.accept()
            else:
                data, remote = sock.recvfrom(1024)
            peer = remote[0]
            assert peer == pair.EGRESS[profile][i]
            family = 6 if i else 4
            mode = MODE.read_text().strip()
            with EVENTS.open("a") as log:
                print(time.time_ns()//1000000, profile, family, service, peer, file=log)
            if service == "dns":
                negative = mode == "errors" and profile == "proxy" and i == 1
                sock.sendto(dns(data, addr, peer, negative), remote)
                continue
            raw_ip = ipaddress.IPv6Address(peer if i else "::ffff:"+peer).packed
            if service == "tls":
                invalid = mode == "errors" and profile == "wg" and not i
                with conn:
                    conn.settimeout(1)
                    try:
                        with (wrong if invalid else context).wrap_socket(conn, server_side=True) as secure:
                            nonce = secure.makefile("rb").read(24)
                            assert len(nonce) == 24
                            secure.sendall(nonce + raw_ip + b"\x01")
                    except ssl.SSLError:
                        if not invalid:
                            raise
                continue
            assert len(data) == 24
            if service == "echo":
                if mode == "shared" or (mode == "single" and profile == "wg" and i == 0):
                    continue
                if mode == "late" and profile == "proxy" and i:
                    (ROOT/"paused").touch()
                    pair.proxy.lab.wait_for(lambda: (ROOT/"changed").exists())
                    (ROOT/"released").write_text(str(time.time_ns()//1000000))
                if mode == "errors" and profile == "proxy" and not i:
                    data = bytes(24)
            sock.sendto(data + raw_ip + b"\x01", remote)


def observers(stack):
    sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", ROOT/"foreign-key", "-out", ROOT/"foreign", "-subj", "/CN=other.lab.test"],
           check=True, stderr=sp.DEVNULL)
    EVENTS.touch()
    MODE.touch()
    servers = {k: spawn(stack, space, sys.executable, "-Bu", __file__, "server", k)
               for k, space in SPACES.items()}
    pair.proxy.lab.wait_for(lambda: all((ROOT/k).exists() for k in SPACES))
    ns(pair.wg.WAN, "nft", "-f", "-", data="""table inet health_witness {
 chain input { type filter hook input priority -10; policy accept;
  iifname "peer" meta l4proto { tcp, udp } th dport 9201-9203 counter
  iifname != "peer" udp dport 9201-9202 counter
  iifname != "peer" tcp flags & (syn | ack) == syn tcp dport 9201 counter
 }
}
""")
    return servers


def observe_wg():
    witness = ns(pair.wg.WAN, "nft", "list", "table", "inet", "health_witness")
    clear, udp, tcp = map(int, re.findall(r"counter packets (\d+)", witness))
    assert clear == 0
    return udp, tcp


def denied(plan, cmd=CMD, error="invalid_health_plan"):
    result = sp.run(cmd, input=json.dumps(plan), text=True, capture_output=True, timeout=8)
    assert result.returncode and not result.stdout and result.stderr.strip() == error, result.stderr


def read_state():
    return (pair.mid("nft", "-s", "list", "ruleset"),
            *(pair.mid("ip", af, kind, "show") for af in ["-4", "-6"] for kind in ["route", "rule"]),
            (ROOT/"managed-proxy.json").read_bytes(),
            tuple(sorted(str(p) for p in ROOT.rglob("*") if p.name != "paused")))


def run_round(plan, mode, failures, ids):
    before = read_state()
    generation = plan["snapshot"]["pair"]["generation"]
    MODE.write_text(mode)
    offset = EVENTS.stat().st_size
    with sp.Popen(CMD, stdin=sp.PIPE, stdout=sp.PIPE, text=True) as p:
        p.stdin.write(json.dumps(plan))
        p.stdin.close()
        first = json.loads(p.stdout.readline())
        assert first["state"] == "unknown" and "results" not in first
        assert first["id"] not in ids and first["generation"] == generation
        ids.add(first["id"])
        if mode == "late":
            pair.proxy.lab.wait_for(lambda: (ROOT/"paused").exists())
            denied(plan, error="health_busy")
            pair.change(plan["snapshot"], "wg")
            changed = time.time_ns()//1000000
            (ROOT/"changed").touch()
        last = json.loads(p.stdout.readline())
        assert p.wait(12) == 0 and not p.stdout.read()
    assert all(first[k] == last[k] for k in ("id", "plan", "expires_ms", "generation"))
    data = EVENTS.read_text()[offset:].splitlines()
    seen = {}
    for entry in data:
        stamp, path, family, service, exit_ip = entry.split()
        assert exit_ip == pair.EGRESS[path][int(family) == 6]
        seen[path, int(family), service] = int(stamp)
    expected = 14 if mode == "stopped" else 20
    assert len(data) == len(seen) == expected, (mode, len(data), seen)
    assert time.time_ns()//1000000 < last["expires_ms"]
    if mode == "late":
        assert last["state"] == "discarded" and "results" not in last
        released = int((ROOT/"released").read_text())
        assert seen["proxy", 6, "echo"] < changed <= released
        order = [(profile, family, service) for profile in SPACES for family in (4, 6)
                 for service in (["wan"] if profile == "plain" else []) + ["dns", "tls", "echo"]]
        print("PASS discarded late generation", generation, "received", len(data), "changed", changed, "released", released,
              *(seen[key] for key in order))
        return
    assert last["state"] == "complete" and len(last["results"]) == 20
    assert before == read_state()
    detail = []
    for r in last["results"]:
        path, family, service = key = r["profile"], r["family"], r["service"]
        assert r["protocol"] == ("tcp" if service == "tls" else "udp")
        assert r["revision"] == plan["snapshot"]["pair"][{"wg": "vpn"}.get(path, path)]["revision"]
        if mode == "stopped" and path == "wg":
            assert key not in seen
        else:
            assert r["started_ms"] <= seen.pop(key) <= r["started_ms"] + r["duration_ms"] + 1
        want = failures.get(key, ("ok", "up"))
        assert (r["outcome"], r["state"]) == want, (mode, key, r["outcome"], r["state"], want)
        if r["outcome"] in ("ok", "dns_negative"):
            assert r["exit"] == pair.EGRESS[path][family == 6]
        detail.append(str(r["started_ms"]) + "/" + str(r["duration_ms"]))
    assert not seen
    print("PASS probes", mode, generation, 20-len(failures), "/20", " ".join(detail), flush=True)
    return last


def setup(stack):
    roles = pair.wg.sandbox()
    pair.wg.topology(roles)
    pair.topology(stack, roles)
    vrev, client = pair.vpn(stack)
    prev, start, stop, release = pair.gateway(stack)
    proc = start()
    case = pair.snapshot(vrev, prev)
    pair.apply(case)
    pair.mid("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    pair.compare(case)
    servers = observers(stack)
    plan = dict(snapshot=case, target=pair.X, certificate=(ROOT/"cert").read_text(),
                clients=[dict(mac=mac, source=ips, exit=out)
                         for (mac, ips), out in zip(pair.CLIENTS.values(), pair.EGRESS.values())])
    print("PASS destinations and exits", pair.X, pair.EGRESS)
    return plan, servers, lambda: pair.rollback(client, proc, stop, release, case["pair"]["generation"])


def exercise(stack):
    plan, servers, cleanup = setup(stack)
    case = plan["snapshot"]
    denied(plan, [pair.AGENT, "path-health"], "health_owner_changed")
    denied(dict(plan, target=["127.0.0.1", pair.X[1]]))
    denied(dict(plan, rogue=True))
    denied(dict(plan, certificate=""))
    denied(dict(plan, clients=plan["clients"][::-1]))
    stale = deepcopy(plan)
    stale["snapshot"]["pair"]["generation"] += 1
    denied(stale, error="health_owner_changed")
    forged = deepcopy(plan)
    forged["snapshot"]["rules"][0]["id"] = "other"
    denied(forged, error="health_owner_changed")
    assert not EVENTS.stat().st_size
    ids = set()
    run_round(plan, "online", {}, ids)
    run_round(plan, "single", {("wg", 4, "echo"): ("no_reply", "down")}, ids)
    servers["wg"].terminate()
    assert servers["wg"].wait(3) != 0
    (ROOT/"wg").unlink()
    counts = observe_wg()
    unavailable = dict(dns="dns_timeout", tls="connect", echo="no_reply")
    run_round(plan, "stopped", {("wg", f, s): (why, "down") for f in (4, 6)
                                 for s, why in unavailable.items()}, ids)
    assert observe_wg() == (counts[0]+4, counts[1]+2)
    servers["wg"] = spawn(stack, SPACES["wg"], sys.executable, "-Bu", __file__, "server", "wg")
    pair.proxy.lab.wait_for(lambda: (ROOT/"wg").exists())
    run_round(plan, "errors", {("proxy", 6, "dns"): ("dns_negative", "down"),
                               ("wg", 4, "tls"): ("certificate", "down"),
                               ("proxy", 4, "echo"): ("bad_reply", "down")}, ids)
    run_round(plan, "shared", {(k, f, "echo"): ("no_reply", "unknown") for k in SPACES for f in (4, 6)}, ids)
    run_round(plan, "late", {}, ids)
    pair.change(case, "proxy")
    run_round(plan, "recovered", {}, ids)
    before = EVENTS.stat().st_size
    time.sleep(3.2)
    assert before == EVENTS.stat().st_size
    assert observe_wg() == (28, 14)
    assert pair.outside()[1] > 0
    assert all(server.poll() is None for server in servers.values())
    print("PASS 134 receiver records + 6 to stopped server, no clear WG probes, no background connections")
    cleanup()


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["child"]:
        with ExitStack() as context:
            exercise(context)
    elif sys.argv[1:2] == ["server"]:
        serve(sys.argv[2])
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "child"],
               timeout=200, check=True)
