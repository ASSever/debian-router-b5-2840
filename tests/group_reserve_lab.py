"""Private group selector. Synthetic Hysteria2 nodes, no host network links."""
from contextlib import ExitStack
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import socket
import ssl
import subprocess as sp
import sys
import threading
import time

import independent_paths_lab as pair
from managed_proxy_lab import ROOT, synthetic
from tun_lab import BOX, ns, run, socket_for, spawn

SPACE = "b5-reserve"
PROGRAM = [pair.AGENT, "group-reserve"]
INGRESS = ["198.18.0.1", "2001:db8:10::1"]
HOSTS = ["198.18.11.2", "198.18.12.2", "198.18.13.2"]


def exits(i):
    return [f"198.18.2{i}.1", f"2001:db8:2{i}::1"]


def reply(data, addr):
    ip = ipaddress.ip_address(addr if ":" in addr else "::ffff:"+addr)
    return data+ip.packed+b"\1"


def receiver(i):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT/"cert", ROOT/"key")

    def record(data, addr, proto, family, port):
        assert len(data) == 24 and addr == exits(i)[family]
        with (ROOT/f"events{i}").open("a") as out:
            print(time.monotonic_ns(), port, proto, addr, data.hex(), file=out)

    def serve(family, addr, proto, port):
        sock = socket_for(addr, proto)
        sock.settimeout(None)
        sock.bind((addr, port))
        if proto == "tcp":
            sock.listen()
        (ROOT/f"ready{i}-{family}-{proto}-{port}").touch()

        def stream(c, peer):
            with c:
                c.settimeout(100)
                if port == 9201:
                    c = context.wrap_socket(c, server_side=True)
                with c, c.makefile("rb") as f:
                    while data := f.read(24):
                        record(data, peer, proto, family, port)
                        c.sendall(reply(data, peer))
                        if port == 9201:
                            break

        while True:
            if proto == "tcp":
                conn, remote = sock.accept()
                threading.Thread(target=stream, args=(conn, remote[0]), daemon=True).start()
                continue
            data, remote = sock.recvfrom(1024)
            record(data, remote[0], proto, family, port)
            if port == 9201 and family and (ROOT/f"delay{i}").exists():
                (ROOT/f"paused{i}").touch()
                pair.proxy.lab.wait_for(lambda: (ROOT/"resume").exists())
            sock.sendto(reply(data, remote[0]), remote)

    for family, addr in enumerate(pair.X):
        for proto in ("tcp", "udp"):
            for port in (9201, 9204):
                threading.Thread(target=serve, args=(family, addr, proto, port), daemon=True).start()
    threading.Event().wait()


def topology(stack):
    pair.wg.sandbox()
    for name in (SPACE, "a", "b", "c", "node1", "node2", "node3", "end1", "end2", "end3"):
        run("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    ns(SPACE, "ip", "link", "add", "clients", "type", "bridge")
    ns(SPACE, "ip", "link", "set", "clients", "up")
    for addr in INGRESS:
        ns(SPACE, "ip", "addr", "add", *pair.proxy.lab.address(addr), "dev", "clients")
    for client, (_, addresses) in pair.CLIENTS.items():
        pair.link(SPACE, "port"+client, client, "peer", [], addresses)
        ns(SPACE, "ip", "link", "set", "port"+client, "master", "clients")
        ns(SPACE, "bridge", "link", "set", "dev", "port"+client, "isolated", "on")
    ns(SPACE, "nft", "-f", "-", data="""table inet observe {
 chain out {type filter hook output priority -5; policy accept;
  oifname "link*" udp dport 24197 counter accept
  oifname "link*" meta l4proto {tcp, udp} counter drop
 }
}""")
    synthetic(ROOT, exits(1))
    config = json.loads((ROOT/"server").read_text())
    lines = []
    servers = {}
    for i, host in enumerate(HOSTS, 1):
        node, end = "node"+str(i), "end"+str(i)
        pair.link(SPACE, "link"+str(i), node, "peer", [host[:-1]+"1"], [host])
        gateway = [f"198.18.2{i}.2", f"2001:db8:2{i}::2"]
        pair.link(node, "out", end, "peer", exits(i), gateway)
        for family, addr in enumerate(pair.X):
            dest = addr + ("/128" if family else "/32")
            ns(end, "ip", "addr", "add", dest, "dev", "lo")
            ns(node, "ip", "route", "add", dest, "via", gateway[family])
        key = secrets.token_urlsafe(32)
        lines.append(f"hy2://{key}@{host}:24197?sni=proxy.lab.test#same")
        config["inbounds"][0].update(listen=host, users=[dict(name="fixture", password=key)])
        config["outbounds"][0].update(inet4_bind_address=exits(i)[0], inet6_bind_address=exits(i)[1])
        (ROOT/node).write_text(json.dumps(config))
        servers[i] = start_node(stack, i)
        spawn(stack, end, sys.executable, "-Bu", __file__, "receive", str(i))
    pair.proxy.lab.wait_for(lambda: len(list(ROOT.glob("ready*"))) == 24)
    return lines, servers


def start_node(stack, i):
    node = "node"+str(i)
    p = spawn(stack, node, BOX, "run", "-c", str(ROOT/node))
    pair.proxy.lab.wait_for(lambda: ":24197" in ns(node, "ss", "-lun"))
    return p


def check_stream(sock, peer):
    nonce = secrets.token_bytes(24)
    sock.sendall(nonce)
    assert sock.recv(41, socket.MSG_WAITALL) == reply(nonce, peer)
    return nonce.hex()


def client_test(expected):
    for family, addr in enumerate(INGRESS):
        for proto in ("tcp", "udp"):
            with socket_for(addr, proto) as sock:
                nonce = secrets.token_bytes(24)
                sock.settimeout(2 if expected else .28)
                try:
                    sock.connect((addr, 9204))
                    sock.sendall(nonce)
                    data = sock.recv(41, socket.MSG_WAITALL)
                except (ConnectionError, socket.timeout):
                    data = b""
                assert data == (reply(nonce, exits(expected)[family]) if expected else b""), (family, proto, expected)
                print(nonce.hex())


def held():
    with socket_for(INGRESS[0], "tcp") as sock:
        sock.connect((INGRESS[0], 9204))
        for line in sys.stdin:
            i = int(line)
            if i:
                print(check_stream(sock, exits(i)[0]))
            else:
                try:
                    assert not sock.recv(1)
                except ConnectionResetError:
                    pass
                print("closed")


def records():
    return [(i, *line.split()) for i in range(1, 4) if (ROOT/f"events{i}").exists()
            for line in (ROOT/f"events{i}").read_text().splitlines()]


class Session:
    def __init__(self, stack, lines, collision=False):
        self.stack = stack
        self.proc = sp.Popen(["ip", "netns", "exec", SPACE, *PROGRAM], text=True, stdin=sp.PIPE,
                             stdout=sp.PIPE, stderr=sp.PIPE)
        stack.callback(pair.proxy.lab.stop, self.proc)
        self.generation = 0
        self.lines = lines
        self.sent = {}
        self.denied = set()
        self.command("update", "updated", feed="\n".join(lines))
        a, b, c = self.ids = self.state["members"]
        rules = [dict(match="cidr", source=pair.CLIENTS[name][1][j], domain=target+("/128" if j else "/32"),
                      target="group:"+group) for name, group in (("a", "own"), ("b", "control"))
                 for j, target in enumerate(pair.X)]
        self.profile = dict(default="block", groups=[dict(name="own", members=[b, a], selected=a),
                                                    dict(name="control", members=[c], selected=c)],
                            rules=rules, subscription_id=self.state["revision"])
        if collision:
            with collision:
                self.command("start", "transport_error", group="own", certificate=(ROOT/"cert").read_text(),
                             profile=self.profile)
                assert not self.state["applied"] and not self.state["live"]
                assert ":27110 " not in ns(SPACE, "ss", "-ltun")
        self.command("start", "started", group="own", certificate=(ROOT/"cert").read_text(), profile=self.profile)
        self.profile_hash = self.state["profile_hash"]
        assert self.state["order"] == [a, b] and not self.state["applied"]

    def command(self, action="status", expected=None, **kw):
        if action != "status" and self.generation:
            kw.setdefault("generation", self.generation)
        self.proc.stdin.write(json.dumps(dict(action=action, **kw))+"\n")
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        assert raw, ("session stopped", action, self.proc.poll())
        assert not any(key in raw for key in ["hy2:", "CERTIFICATE", *[v.split("@")[0][6:] for v in self.lines]])
        self.state = json.loads(raw)
        assert self.state["result"] == (expected or action), (action, self.state["result"])
        self.generation = self.state["generation"]
        if hasattr(self, "profile_hash"):
            assert self.state["profile_hash"] == self.profile_hash
        return self.state

    def wait(self, predicate, timeout=24):
        until = time.monotonic()+timeout
        while time.monotonic() < until:
            if predicate(self.command()):
                return
            time.sleep(.06)
        raise AssertionError(("timeout", self.state["rounds"], list(self.state["outcomes"].values())
                              if self.state["outcomes"] else [], self.state["decision"]["status"]))

    def chosen(self, slot):
        start = time.monotonic()
        self.wait(lambda st: st["applied"] == (self.ids[slot-1] if slot else 0))
        print("PASS selected", slot, "at", self.state["now_ms"], self.state["decision"]["status"],
              "round", self.state["rounds"], "wait", round(time.monotonic()-start, 3))

    def traffic(self, slot, denied=False):
        for client, expected in (("a", slot), ("b", 3), ("c", 0)):
            if client == "c" and not denied:
                continue
            nonces = ns(client, sys.executable, "-Bu", __file__, "client", str(expected)).splitlines()
            assert len(nonces) == 4
            if expected:
                self.sent.update(dict.fromkeys(nonces, expected))
            else:
                self.denied.update(nonces)

    def hold(self, client):
        p = sp.Popen(["ip", "netns", "exec", client, sys.executable, "-Bu", __file__, "held"],
                     stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        self.stack.callback(pair.proxy.lab.stop, p)

        def exchange(which):
            p.stdin.write(str(which)+"\n")
            p.stdin.flush()
            nonce = p.stdout.readline().strip()
            if which:
                assert len(nonce) == 48
                self.sent[nonce] = which
            else:
                assert nonce == "closed"
        return exchange

    def stop(self):
        self.proc.stdin.close()
        assert self.proc.wait(6) == 0 and not self.proc.stderr.read()
        assert not re.search(":27(11|12|13)[0-3] ", ns(SPACE, "ss", "-ltun"))

    def verify(self):
        data = [(nonce, i) for i, _, port, _, _, nonce in records() if port == "9204"]
        assert sorted(data) == sorted(self.sent.items())
        assert self.denied.isdisjoint(dict(data))
        witness = ns(SPACE, "nft", "list", "table", "inet", "observe")
        encrypted, clear = map(int, re.findall(r"counter packets (\d+)", witness))
        assert encrypted > 0 and clear == 0
        print("PASS received", len(data), Counter(self.sent.values()), "denied", len(self.denied),
              "clear", clear, "encrypted", encrypted, "health receipts", len(records())-len(data))


def exercise(stack):
    lines, servers = topology(stack)
    session = Session(stack, lines)
    a, b, control = session.ids
    session.chosen(1)
    held_control = session.hold("b")
    held_control(3)
    session.traffic(1, True)
    revision = session.command("update", "updated", feed="\n".join(reversed(lines)))["revision"]
    assert session.state["members"] == [control, b, a] and session.state["applied"] == a
    session.command("update", "subscription_error", feed=lines[0]+"\ninvalid")
    assert session.state["revision"] == revision and session.state["applied"] == a
    session.command("manual", "unknown_member", member=control)
    session.command("revoke", "conflict", member=a, generation=1)
    session.traffic(1)
    print("PASS reorder, partial feed preserved, control pin and stale write denied")
    pair.proxy.lab.stop(servers[1])
    failure = time.monotonic()
    session.chosen(2)
    assert session.state["history"][-1]["reason"] == "failed_over"
    session.traffic(2)
    print("PASS failure to backup transfer", round(time.monotonic()-failure, 3))
    held_control(3)
    servers[1] = start_node(stack, 1)
    recovery = time.monotonic()
    session.chosen(1)
    hist = session.state["history"]
    assert hist[-1]["reason"] == "preferred_recovered" and hist[-1]["at_ms"]-hist[-2]["at_ms"] >= 10000
    session.traffic(1)
    print("PASS restoration to preferred transfer", round(time.monotonic()-recovery, 3))
    # Transport is working for TCP, but the only permitted manual exit
    # cannot deliver UDP. The automatic reserve must not bypass the pin.
    ns("node2", "nft", "-f", "-", data="""table inet loss {
 chain output {type filter hook output priority -5; policy accept;
  oifname "out" udp dport 9201 counter drop
 }
}""")
    session.command("manual", member=b)
    start = session.state["rounds"]
    session.wait(lambda s: s["rounds"] >= start+3)
    assert not session.state["applied"] and session.state["state"] == "manual"
    assert session.state["outcomes"][str(b)] == ["ok", "ok", "no_reply", "no_reply"]
    session.traffic(0, True)
    ns("node2", "nft", "delete", "table", "inet", "loss")
    session.chosen(2)
    session.traffic(2)
    print("PASS UDP-only failure, manual restriction, fresh manual retry")
    # Freeze a successful A reply while B is removed and replaced. A remains
    # permitted, but the whole previous round must lose its vote.
    (ROOT/"delay1").touch()
    pair.proxy.lab.wait_for(lambda: (ROOT/"paused1").exists())
    before = session.state["discarded"]
    successes = session.state["discarded_success"]
    rotated = lines[1].replace("hy2://", "hy2://new-")
    session.command("update", "member_removed", feed="\n".join([lines[0], rotated, lines[2]]))
    (ROOT/"resume").touch()
    session.wait(lambda s: s["discarded"] == before+1)
    assert session.state["discarded_success"] > successes
    assert not session.state["applied"] and not session.state["outcomes"]
    assert b not in session.state["members"] and b not in session.state["live"]
    session.command("manual", "unknown_member", member=session.state["members"][1])
    session.traffic(0)
    held_control(3)
    session.command("auto")
    session.chosen(1)
    session.traffic(1)
    print("PASS late generation discarded, no credential replacement grant")
    ongoing = session.hold("a")
    ongoing(1)
    session.command("revoke", member=a)
    ongoing(0)
    session.command("update", "updated", feed="\n".join(lines))
    assert session.state["members"][0] == a and session.state["members"][1] != b
    session.command("manual", "unknown_member", member=a)
    session.command("update", "updated", feed=lines[2])
    session.wait(lambda s: s["rounds"] >= start+10)
    assert session.state["state"] == "no_reserve" and not session.state["applied"] and not session.state["live"]
    session.traffic(0, True)
    held_control(3)
    assert all(p.poll() is None for p in servers.values())
    print("PASS revocation terminates stream, control uninterrupted, no stale or random fallback")
    session.stop()
    session.verify()
    print("PASS clean shutdown")


def interruptions(stack):
    assert run("systemd-detect-virt", "--vm") == "kvm"
    lines, _ = topology(stack)
    # Enter the same private network only for a controlled port collision.
    busy = sp.Popen(["ip", "netns", "exec", SPACE, sys.executable, "-Bu", "-c",
                     "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1',27121)); "
                     "s.listen(); print('ready'); sys.stdin.read()"], stdin=sp.PIPE, stdout=sp.PIPE)
    stack.callback(pair.proxy.lab.stop, busy)
    assert busy.stdout.readline() == b"ready\n"
    session = Session(stack, lines, collision=busy)
    session.chosen(1)
    session.traffic(1)
    session.proc.kill()
    assert session.proc.wait(4) == -9
    pair.proxy.lab.wait_for(lambda: not re.search(":27(11|12|13)[0-3] ", ns(SPACE, "ss", "-ltun")))
    assert len(ns("a", sys.executable, "-Bu", __file__, "client", "0").splitlines()) == 4
    session.verify()
    restored = Session(stack, lines)
    assert not restored.state["history"] and not restored.state["applied"]
    restored.command("manual", member=restored.ids[0])
    restored.chosen(1)
    restored.traffic(1)
    restored.stop()
    print("PASS collision rolls back, crash closes all workers, empty restart, manual fresh selection")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["child"]:
        with ExitStack() as context:
            exercise(context)
    elif sys.argv[1:] == ["interrupt"]:
        with ExitStack() as context:
            interruptions(context)
    elif sys.argv[1:2] == ["receive"]:
        receiver(int(sys.argv[2]))
    elif sys.argv[1:2] == ["client"]:
        client_test(int(sys.argv[2]))
    elif sys.argv[1:] == ["held"]:
        held()
    else:
        assert sys.argv[1:] in ([], ["g7"]) and os.getpid() != 1
        assert sp.run(PROGRAM, input=b"", capture_output=True).returncode
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "interrupt" if sys.argv[1:] else "child"],
               timeout=185, check=True)
