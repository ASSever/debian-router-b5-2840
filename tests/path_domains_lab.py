"""Private managed-DNS matrix. Use the installed agent on Debian 13 as root."""
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess as sp
import sys
import time

import path_sources_lab as lab
from tun_lab import TARGET, run, ns, spawn

OTHER = ["198.51.100.3", "2001:db8:2::3"]
ENTRY = "entry.ok.lab.test"
ADJACENT = "notok.lab.test"
TABLE = "b5_domains"
DNS = "192.0.2.1"
ALIAS_TTL = 12


def serve(stack, target, *, empty=False):
    pid = Path("/run/domains.pid")
    assert not pid.exists()
    cmd = ["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts",
           "--no-resolv", "--bind-interfaces", "--interface=blue", "--except-interface=lo",
           "--user=root", "--group=root", "--local=/lab.test/", "--pid-file=" + str(pid),
           "--host-record=real.lab.test," + ",".join(target) + ",60",
           f"--cname={ENTRY},real.lab.test,{ALIAS_TTL}",
           "--host-record=" + ADJACENT + "," + ",".join(OTHER) + ",23",
           "--host-record=only4.lab.test,198.51.100.2,12"]
    if empty:
        cmd = [arg for arg in cmd if not arg.startswith(('--host-record=real.', '--cname='))]
    child = sp.Popen(cmd)
    stack.callback(lab.stop, child)
    lab.wait_for(pid.exists)
    assert child.poll() is None
    return child


def read_exact(sock, size):
    out = b""
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise EOFError
        out += chunk
    return out


def query(name, kind):
    number = 1 if kind == "A" else 28
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    packet = struct.pack("!6H", 321, 256, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", number, 1)
    stream = kind == "AAAA"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect((DNS, 53))
        if stream:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            reply = read_exact(sock, struct.unpack("!H", read_exact(sock, 2))[0])
        else:
            sock.send(packet)
            reply = sock.recv(4097)
    assert len(reply) <= 4096 and reply[:2] == packet[:2] and reply[2] & 128
    print(base64.b64encode(reply).decode())


def lookup(client, name=ENTRY, kind="A"):
    seen = int(time.time())
    wire = ns(client, sys.executable, "-B", __file__, "query", name, kind)
    reply = base64.b64decode(wire)
    flags, qd, an = struct.unpack("!HHH", reply[2:8])
    assert qd == 1
    if name == "missing.lab.test" or (name == ENTRY and not an):
        assert flags & 15 == 3 and an == 0
    elif name == "only4.lab.test":
        assert flags & 15 == 0 and an == 0
    else:
        assert flags & 15 == 0 and an > 0
    return dict(key=lab.KEYS[client == "b"], seen=seen, id=321, name=name, type=kind, wire=wire)


def both(client, name=ENTRY):
    return [lookup(client, name, kind) for kind in ("A", "AAAA")]


def matrix():
    snap = lab.example()
    snap["rules"] = [
        dict(lab.rule(5, "device:" + lab.KEYS[0]), destination="*.OK.LAB.Test."),
        dict(lab.rule(6, "device:" + lab.KEYS[0], "deny"), destination=ADJACENT),
        lab.rule(7, "device:" + lab.KEYS[1]),
    ]
    snap["dns"] = dict(mode="managed", complete=True, replies=[], targets=TARGET + OTHER)
    return snap


def marker():
    metadata = json.loads(run("nft", "-j", "list", "set", "inet", TABLE, "generation"))["nftables"]
    return next(row["set"]["elem"] for row in metadata if "set" in row)


def apply(snap, interrupt=False):
    m = snap["sources"]
    m.update(generation=m["generation"] + 1, at=int(time.time()))
    batch = run(lab.AGENT, "path-domain-batch", data=json.dumps(snap)) + "\n"
    old = marker()
    assert old == [m["generation"] - 1]
    run("nft", "-c", "-f", "-", data=batch)
    assert marker() == old
    if interrupt:
        bad = batch + "flush set inet b5_domains absent\n"
        assert sp.run(["nft", "-f", "-"], input=bad, text=True, stderr=sp.DEVNULL).returncode != 0
        assert marker() == old
        m["generation"] -= 1
        return
    run("nft", "-f", "-", data=batch)
    assert marker() == [m["generation"]]
    assert sp.run(["nft", "-f", "-"], input=batch, text=True, stderr=sp.DEVNULL).returncode != 0
    assert marker() == [m["generation"]]


def exercise(stack):
    lab.sandbox()
    # Replace only the empty fixture table in the private namespace.
    table = lab.BASE.replace("b5_sources", TABLE)
    for family, token in (("4", "ip"), ("6", "ip6")):
        table = table.replace(f"ipv{family}_addr;", f"ipv{family}_addr . ipv{family}_addr;")
        table = table.replace(f"{token} saddr @", f"{token} saddr . {token} daddr @")
    run("nft", "-f", "-", data="delete table inet b5_sources\n" + table)
    a = ["192.0.2.100", "2001:db8:1::100"]
    b = ["192.0.2.40", "2001:db8:1::40"]
    for client, ips in [("a", a), ("b", b)]:
        lab.configure(client, ips, [DNS, "2001:db8:1::1"])
    for ip in OTHER:
        ns("server", "ip", "addr", "add", *lab.address(ip), "dev", "peer")
    for ip in TARGET + OTHER:
        for proto in ("tcp", "udp"):
            spawn(stack, "server", sys.executable, "-B", lab.__file__, "echo", ip, proto)
    child = serve(stack, TARGET)
    snap = matrix()
    dns, m = snap["dns"], snap["sources"]
    m["generation"] = 0

    def refresh():
        m["observations"] = lab.observe("blue", lab.A, a, leased=False) + lab.observe("blue", lab.B, b, leased=False)

    def verify(client, targets, reason):
        mac, pair = (lab.A, a) if client == "a" else (lab.B, b)
        m["at"] = int(time.time())
        lab.check(snap, client, mac, pair, reason == "selected", reason, targets=targets, table=TABLE)

    refresh()
    dns["replies"] = both("b")
    apply(snap)
    verify("a", TARGET, "unknown_destination")
    verify("b", TARGET, "selected")
    dns["replies"] += both("a") + both("a", ADJACENT)
    apply(snap)
    verify("a", TARGET, "selected")
    d = lab.forecast(snap)["domain"]
    assert d["chain"] == [ENTRY, "real.lab.test"]
    assert d["until"] == dns["replies"][3]["seen"] + ALIAS_TTL
    verify("a", OTHER, "deny")
    verify("b", OTHER, "selected")
    print("PASS A over UDP, AAAA over TCP, CNAME minimum, suffix boundary, isolated clients")
    lab.stop(child)
    child = serve(stack, OTHER)
    # No new generation. The old IP must expire in the kernel by itself.
    time.sleep(max(0, d["until"] + .3 - time.time()))
    verify("a", TARGET, "unknown_destination")
    verify("b", TARGET, "selected")
    refresh()
    dns["replies"] += both("a")
    apply(snap, interrupt=True)
    verify("b", OTHER, "selected")
    apply(snap)
    verify("a", OTHER, "ambiguous_destination")
    verify("a", TARGET, "unknown_destination")
    verify("b", OTHER, "selected")
    print("PASS TTL withdrawal, new reply and incompatible shared IP denied")
    # After the conflicting binding expires, query the new address again.
    time.sleep(max(0, dns["replies"][5]["seen"] + 23.2 - time.time()))
    dns["replies"] += both("a")
    apply(snap)
    verify("a", OTHER, "selected")
    verify("a", TARGET, "unknown_destination")
    verify("b", TARGET, "selected")
    # A same-second repeat must remove a live rule in the actual kernel.
    dns["replies"].extend(dns["replies"][-2:])
    apply(snap)
    verify("a", OTHER, "dns_order")
    verify("b", OTHER, "selected")
    del dns["replies"][-2:]
    for mode in ("external", "literal"):
        dns["mode"] = mode
        apply(snap)
        verify("a", OTHER, "unknown_destination")
        verify("b", TARGET, "selected")
    print("PASS switched IP, external resolver and direct IP have no domain grant")
    dns["mode"] = "managed"
    lab.stop(child)
    serve(stack, OTHER, empty=True)
    negative = both("a")
    # Replay an actual NXDOMAIN with the preceding positive's timestamp
    # to model coarse observer resolution, then check the original events.
    previous = dns["replies"][-2:]
    dns["replies"] = previous + [dict(new, seen=old["seen"]) for old, new in zip(previous, negative)]
    apply(snap)
    verify("a", OTHER, "dns_order")
    verify("b", OTHER, "selected")
    dns["replies"] = negative + [lookup("a", "only4.lab.test", "AAAA")]
    refresh()
    apply(snap)
    verify("a", OTHER, "unknown_destination")
    verify("b", OTHER, "selected")
    # Restore pre-test policy using a fresh generation without any DNS grants.
    dns["replies"] = []
    snap["rules"] = [lab.rule(7, "device:" + lab.KEYS[1])]
    apply(snap)
    verify("a", TARGET, "no_match")
    verify("b", TARGET, "selected")
    verify("a", OTHER, "no_match")
    verify("b", OTHER, "selected")
    lookup("b", ADJACENT)
    print("PASS NXDOMAIN, NODATA, local DNS and original restrictions, generation", marker(),
          "arrived", lab.counter("arrived"), "blocked", lab.counter("denied", TABLE))


def api_test():
    from regression_lab import authenticated, guard
    guard()
    q = authenticated()
    snap = matrix()
    stamp = snap["sources"]["at"]
    snap["sources"]["observations"] = [dict(key=lab.KEYS[0], ip=snap["packet"]["source"],
                                            seen=stamp, until=stamp+60, origin="arp")]
    hostname = b"".join(bytes([len(part)]) + part.encode() for part in ENTRY.split(".")) + b"\x00"
    msg = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + hostname + struct.pack("!HH", 1, 1)
    msg += struct.pack("!HHHIH", 0xc00c, 1, 1, 12, 4) + socket.inet_aton(TARGET[0])
    snap["dns"]["replies"] = [dict(key=lab.KEYS[0], name=ENTRY, type="A", id=1, seen=stamp,
                                   wire=base64.b64encode(msg).decode())]
    try:
        for delta, reason in [(0, "selected"), (12, "unknown_destination")]:
            snap["sources"]["at"] = stamp + delta
            d = lab.forecast(snap)
            assert d == q("/api/network/path/simulate", 200, "POST", snap)
            assert d["reason"] == reason
        snap["dns"]["replies"][0]["id"] = 2
        assert q("/api/network/path/simulate", 200, "POST", snap)["reason"] == "invalid_dns_answer"
        print("PASS API/agent DNS, expiry, transaction mismatch")
    finally:
        q("/api/auth/session", 204, "DELETE")


def main():
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    args = sys.argv[1:]
    if args == ["--child"]:
        with ExitStack() as stack:
            exercise(stack)
    elif not args:
        assert os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-B", "-u", __file__, "--child"],
               timeout=150, check=True)
    elif args == ["api"]:
        api_test()
    elif len(args) == 3 and args[0] == "query" and args[1] in (ENTRY, ADJACENT, "only4.lab.test"):
        query(*args[1:])
    else:
        raise SystemExit("Unexpected argument")


if __name__ == "__main__":
    main()
