"""Flow admission on a private pair. No network object in the host stack."""
from collections import Counter
from contextlib import ExitStack
from copy import deepcopy
import json
import os
import re
import resource
import secrets
import socket
import subprocess as sp
import sys
import threading
import time

import path_health_lab as health
from managed_proxy_lab import ROOT
from tun_lab import ns, run, socket_for, spawn

pair = health.pair
PORT = 9205
CMD = ["ip", "netns", "exec", pair.MIDDLE, pair.AGENT, "flow-reserve"]
DATA = ROOT/"arrived"
SINK = "flow-sink"


def serve(name):
    def record(sock, addr, data, family, proto):
        peer = addr[0]
        assert peer == pair.EGRESS[name][family]
        assert len(data) == 16
        with DATA.open("a") as out:
            print(time.monotonic_ns(), name, family, proto, peer, data.hex(), file=out)
        if proto == "tcp":
            sock.sendall(data+peer.encode().ljust(48))
        else:
            sock.sendto(data+peer.encode().ljust(48), addr)

    def serve_stream(c, peer, family):
        with c, c.makefile("rb") as f:
            while data := f.read(16):
                record(c, peer, data, family, "tcp")

    def worker(family, addr, proto):
        with socket_for(addr, proto) as sock:
            sock.settimeout(None)
            sock.bind((addr, PORT))
            if proto == "tcp":
                sock.listen(10)
            (ROOT/f"open-{name}-{family}-{proto}").touch()
            while True:
                if proto == "tcp":
                    c, peer = sock.accept()
                    threading.Thread(target=serve_stream, args=(c, peer, family), daemon=True).start()
                else:
                    data, peer = sock.recvfrom(1024)
                    record(sock, peer, data, family, proto)

    for i, addr in enumerate(pair.X):
        for proto in ("tcp", "udp"):
            threading.Thread(target=worker, args=(i, addr, proto), daemon=True).start()
    threading.Event().wait()


def client():
    opened = {}
    for line in sys.stdin:
        ident, proto, family, want = line.split()
        i = int(family)
        nonce = secrets.token_bytes(16)
        fresh = ident == "new" or ident not in opened
        sock = socket_for(pair.X[i], proto) if fresh else opened[ident]
        sock.settimeout(.42 if want == "block" else 3)
        response = b""
        try:
            if fresh:
                sock.connect((pair.X[i], PORT))
            sock.sendall(nonce)
            response = sock.recv(64, socket.MSG_WAITALL)
        except (ConnectionError, socket.timeout):
            pass
        if ident == "new":
            sock.close()
        else:
            opened[ident] = sock
        if want == "block":
            assert not response, (ident, proto, i, response[16:])
        else:
            assert response == nonce+pair.EGRESS[want][i].encode().ljust(48), (ident, proto, i, want, response[16:])
        print(nonce.hex())


class Trials:
    def __init__(self, stack):
        self.stack = stack
        self.plan, self.servers, self.cleanup = health.setup(stack)
        pair.proxy.lab.stop(self.servers["proxy"])
        (ROOT/"proxy").unlink()
        provider_links()
        self.servers["proxy"] = spawn(stack, SINK, sys.executable, "-Bu", health.__file__, "server", "proxy")
        pair.proxy.lab.wait_for(lambda: (ROOT/"proxy").exists())
        DATA.touch()
        self.clients = {}
        self.sent = {}
        self.denied = set()
        for name, space in health.SPACES.items():
            spawn(stack, SINK if name == "proxy" else space, sys.executable, "-Bu", __file__, "server", name)
        for name in pair.CLIENTS:
            p = sp.Popen(["ip", "netns", "exec", name, sys.executable, "-Bu", __file__, "client"],
                         text=True, stdin=sp.PIPE, stdout=sp.PIPE)
            stack.callback(pair.proxy.lab.stop, p)
            self.clients[name] = p
        pair.proxy.lab.wait_for(lambda: len(list(ROOT.glob("open-*"))) == 12)
        ns(pair.wg.WAN, "nft", "-f", "-", data="""table inet extra {
 chain input { type filter hook input priority -10; policy accept;
  iifname "peer" meta l4proto {tcp, udp} th dport 9205 counter
  iifname "peer" udp dport 51828 counter
 }
}""")

    def start(self, capacity=128, lifetime=180):
        self.request = dict(health=self.plan, backup="wg", capacity=capacity, lifetime_seconds=lifetime)
        self.proc = sp.Popen(CMD, text=True, stdin=sp.PIPE, stdout=sp.PIPE)
        self.stack.callback(pair.proxy.lab.stop, self.proc)
        self.command(json.dumps(self.request), "blocked")
        self.applied("block")

    def send(self, cmd):
        self.proc.stdin.write(cmd+"\n")
        self.proc.stdin.flush()

    def command(self, cmd, expected=None):
        self.send(cmd)
        raw = self.proc.stdout.readline()
        assert raw, (expected or cmd[:12], self.proc.poll())
        self.state = json.loads(raw)
        assert self.state["state"] == (expected or cmd)
        if cmd == "round" and not expected:
            print("round", self.state["epoch"], self.state["round"], self.state["at_ms"],
                  *(v["applied"] for v in self.state["lanes"].values()), flush=True)

    def applied(self, target):
        for key, lane in self.state["lanes"].items():
            want = target if isinstance(target, str) else target[key]
            assert lane["applied"] == want, (key, lane, want)

    def rounds(self, n, expected):
        for _ in range(n):
            self.command("round")
        self.applied(expected)

    def one(self, name, want, ident="new", proto="udp", i=0):
        proc = self.clients[name]
        proc.stdin.write(f"{ident} {proto} {i} {want}\n")
        proc.stdin.flush()
        nonce = proc.stdout.readline().strip()
        assert len(nonce) == 32, (name, ident, proto, i, want)
        if want == "block":
            self.denied.add(nonce)
        else:
            self.sent[nonce] = (want, str(i), proto)

    def check(self, want, strict="wg"):
        for i in (0, 1):
            for proto in ("tcp", "udp"):
                for name, path in (("b", want), ("a", strict), ("c", "plain")):
                    self.one(name, path, "new", proto, i)
        print("PASS new", want, "strict", strict, "control plain", len(self.sent), len(self.denied))

    def verify(self):
        received = {}
        for row in DATA.read_text().splitlines():
            _, path, family, proto, peer, nonce = row.split()
            assert nonce not in received and peer == pair.EGRESS[path][int(family)]
            received[nonce] = (path, family, proto)
        assert self.denied.isdisjoint(received) and received == self.sent
        raw = ns(pair.wg.WAN, "nft", "list", "table", "inet", "extra")
        clear, protected = map(int, re.findall(r"counter packets (\d+)", raw))
        assert not clear and protected > 0 and not pair.outside()[0]
        assert all(v.poll() is None for v in self.servers.values())
        print("PASS unique transfers", len(received), Counter(p for p, _, _ in received.values()),
              "blocked", len(self.denied), "clear", clear, "encrypted", protected,
              "health observed", len(health.EVENTS.read_text().splitlines()))

    def restore(self):
        self.command("proxy")
        self.rounds(3, "proxy")
        self.command("restore", "restored")
        assert self.proc.wait(4) == 0
        self.plan["snapshot"]["pair"]["generation"] += 1
        assert "flow_" not in pair.mid("nft", "-s", "list", "table", "inet", "b5_pair")
        self.check("proxy")
        print("PASS previous projection restored with fresh primary")


def outage(space, down):
    if down:
        ns(space, "nft", "-f", "-", data="""table inet lost {
 chain input {type filter hook input priority -40; policy accept;
  tcp dport 9201 counter reject with tcp reset
  meta l4proto {tcp, udp} th dport {9201,9202,9205} counter drop
 }
}""")
    else:
        ns(space, "nft", "delete", "table", "inet", "lost")


def provider_links():
    run("ip", "netns", "add", SINK)
    ns(SINK, "ip", "link", "set", "lo", "up")
    for addr in pair.X:
        dest = addr + ("/128" if ":" in addr else "/32")
        ns(pair.REMOTE, "ip", "addr", "del", dest, "dev", "lo")
        ns(SINK, "ip", "addr", "add", dest, "dev", "lo")
    for i, peer in [(24, "primary"), (25, "standby")]:
        pair.link(pair.REMOTE, peer, SINK, peer,
                  [f"198.18.{i}.1", f"2001:db8:{i}::1"], [f"198.18.{i}.2", f"2001:db8:{i}::2"])
    ns(pair.REMOTE, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    alternate(False)


def alternate(use):
    if use:
        ns(SINK, "nft", "-f", "-", data="""table inet line {
 chain input { type filter hook input priority -30; policy accept;
  iifname "standby" meta l4proto {tcp, udp} th dport 9205 counter
  iifname "primary" meta l4proto {tcp, udp} th dport 9205 counter
 }
}""")
    if not use:
        ns(SINK, "ip", "link", "set", "primary", "up")
        for space, addr in [(pair.REMOTE, "2001:db8:24::1"), (SINK, "2001:db8:24::2")]:
            ns(space, "ip", "addr", "replace", addr+"/64", "dev", "primary", "nodad")
            assert addr+"/64" in ns(space, "ip", "-6", "addr", "show", "primary")
    k = 25 if use else 24
    for i, addr in enumerate(pair.X):
        ns(pair.REMOTE, "ip", "route", "replace", addr, "via", [f"198.18.{k}.2", f"2001:db8:{k}::2"][i])
        ns(SINK, "ip", "route", "replace", pair.EGRESS["proxy"][i], "via",
           [f"198.18.{k}.1", f"2001:db8:{k}::1"][i])
    if use:
        ns(SINK, "ip", "link", "set", "primary", "down")
    # Do not let a coordinator resume before ARP and NDP on the chosen
    # virtual wire have completed. Both directions must use the new hop.
    for family, target in enumerate(pair.X):
        dev = "standby" if use else "primary"
        for side, dest in [(pair.REMOTE, target), (SINK, pair.EGRESS["proxy"][family])]:
            assert "dev "+dev in ns(side, "ip", "route", "get", dest)
        for side, suffix in [(pair.REMOTE, 2), (SINK, 1)]:
            remote = f"2001:db8:{k}::{suffix}" if family else f"198.18.{k}.{suffix}"
            ns(side, "ping", "-n", "-c3", "-i", ".2", "-W2", remote)


def timeline(t):
    t.start()
    t.check("block")
    t.rounds(3, "proxy")
    t.check("proxy")
    t.one("b", "proxy", "first", "tcp")
    t.one("b", "proxy", "flow", "udp")
    t.one("a", "wg", "strict", "tcp")
    t.one("c", "plain", "control", "tcp")
    outage(SINK, True)
    failed = time.monotonic()
    t.rounds(2, "wg")
    t.check("wg")
    print("PASS failure to transfers", round(time.monotonic()-failed, 3))
    t.one("b", "block", "flow", "udp")
    t.one("a", "wg", "strict", "tcp")
    t.one("c", "plain", "control", "tcp")
    t.one("b", "wg", "second", "tcp")
    t.one("b", "wg", "second-udp", "udp")
    outage(SINK, False)
    recovered = time.monotonic()
    t.rounds(4, "proxy")
    t.check("proxy")
    print("PASS recovery to transfers", round(time.monotonic()-recovered, 3))
    t.one("b", "proxy", "first", "tcp")
    t.one("b", "proxy", "flow", "udp")
    t.one("b", "wg", "second", "tcp")
    t.one("b", "wg", "second-udp", "udp")
    print("PASS preserved old TCP and UDP on each exit, missed UDP during outage")

    t.command("hold")
    t.command("round", "wan_busy")
    t.command("vpn", "conflict")
    t.one("b", "block", "flow", "udp")
    t.check("block")
    alternate(True)
    t.command("resume")
    t.rounds(3, "proxy")
    t.check("proxy")
    raw = ns(SINK, "nft", "list", "table", "inet", "line")
    other, original = map(int, re.findall(r"counter packets (\d+)", raw))
    assert other > 0 and not original
    print("PASS virtual WAN standby", other, "original", original)
    t.command("hold")
    alternate(False)
    t.command("resume")
    t.command("direct", "denied")
    t.command("zapret", "denied")
    t.command("vpn")
    t.rounds(3, "wg")
    t.check("wg")
    t.command("auto")
    t.rounds(3, "proxy")
    outage(SINK, True)
    outage(pair.wg.WAN, True)
    t.rounds(2, "block")
    t.command("direct", "denied")
    t.check("block", "block")
    outage(pair.wg.WAN, False)
    outage(SINK, False)
    t.command("restore", "not_confirmed")
    t.restore()


def limits(t, crash):
    case = t.plan["snapshot"]
    req = dict(health=t.plan, backup="wg", capacity=8, lifetime_seconds=15)
    for malformed in [dict(req, backup="plain"), dict(req, backup="zapret"), dict(req, capacity=4097),
                      dict(req, lifetime_seconds=0), dict(req, script="bad")]:
        before = health.read_state()
        bad = sp.run(CMD, input=json.dumps(malformed), text=True, capture_output=True, timeout=10)
        assert bad.returncode and not bad.stdout and bad.stderr.strip() == "invalid_flow_reserve"
        assert before == health.read_state()
    t.start(8, 15)
    t.rounds(3, "proxy")
    for i in range(8):
        t.one("b", "proxy", "full"+str(i))
    t.one("b", "block")
    t.one("b", "proxy", "new", "tcp", 1)
    t.one("b", "proxy", "full0")
    t.one("a", "wg")
    t.one("c", "plain")
    t.rounds(5, "proxy")
    t.one("b", "block", "full0")
    t.one("b", "proxy")
    print("PASS capacity 8, new blocked, old valid, expired ID denied, free slot reused")
    t.one("b", "proxy", "tcp4", "tcp")
    t.one("b", "proxy", "udp4")
    for space in (SINK, pair.wg.WAN):
        ns(space, "nft", "-f", "-", data="""table inet mixed {
 chain input { type filter hook input priority -35; policy accept;
  meta nfproto ipv4 tcp dport 9201 counter reject with tcp reset
 }
}""")
    t.rounds(2, dict(tcp4="block", udp4="proxy", tcp6="proxy", udp6="proxy"))
    t.one("b", "block", "tcp4", "tcp")
    t.one("b", "block", "new", "tcp")
    t.one("b", "proxy", "udp4")
    t.one("b", "proxy", "new", "tcp", 1)
    for space in (SINK, pair.wg.WAN):
        ns(space, "nft", "delete", "table", "inet", "mixed")
    print("PASS old and new TCP4 closed, UDP4 and TCP6 retained")
    # Keep a sample in flight while the external owner replaces the entire
    # table. Its new policy explicitly tries direct for the VPN-only source.
    health.MODE.write_text("late")
    t.send("round")
    pair.proxy.lab.wait_for(lambda: (ROOT/"paused").exists())
    pair.change(case, "wg", strict="plain")
    (ROOT/"changed").touch()
    assert t.proc.wait(10) != 0 and not t.proc.stdout.read()
    health.MODE.write_text("online")
    assert "flow_" not in pair.mid("nft", "-s", "list", "table", "inet", "b5_pair")
    t.check("wg", "block")
    pair.change(case, "proxy")
    t.check("proxy")
    print("PASS stale round rejected, no direct for strict source")
    t.start()
    t.rounds(3, "proxy")
    t.one("b", "proxy", "last")
    if crash:
        t.proc.kill()
        assert t.proc.wait(4) == -9
        time.sleep(16)
    else:
        t.proc.stdin.close()
        assert t.proc.wait(4) == 0
    t.one("b", "block", "last")
    t.check("block")
    print("PASS no old or new admission after", "SIGKILL and lease" if crash else "EOF")
    # The unowned projection stays closed. Verify the untouched protected
    # executor and release it only after isolating forwarding in cleanup.


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:2] == ["child"]:
        with ExitStack() as context:
            t = Trials(context)
            if len(sys.argv) == 2:
                timeline(t)
            else:
                limits(t, sys.argv[2] == "crash")
            t.verify()
            t.cleanup()
    elif sys.argv[1:2] == ["server"]:
        serve(sys.argv[2])
    elif sys.argv[1:] == ["client"]:
        client()
    else:
        assert sys.argv[1:] in ([], ["limits"], ["crash"]) and os.getpid() != 1
        if sys.argv[1:] == ["crash"]:
            assert run("systemd-detect-virt", "--vm") == "kvm"
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "child", *sys.argv[1:]],
               timeout=300, check=True)
