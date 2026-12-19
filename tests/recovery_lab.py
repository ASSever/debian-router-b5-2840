"""Controlled failure and return on a disposable B5 release guest only."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import threading
import time

import paths_lab
import transparent_lab as t
from tun_lab import run, spawn, ns
from zapret_lab import TARGET

HISTORY = Path("/var/lib/debian-router-agent/path-history.json")
BASE = dict(order=["proxy", "direct"], down=2, up=2, cooldown_seconds=4,
            interval_seconds=1, server_name="proxy.lab.test", fail="block",
            **{"return": "prefer"})


def server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/root/lab96/lab.crt", "/root/lab96/lab.key")

    def serve(conn, peer):
        try:
            conn.settimeout(4)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(60)
                while tls.recv(32):
                    tls.sendall(peer[0].encode())
        except OSError:
            conn.close()

    def datagrams():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((TARGET, 19302))
            while True:
                data, peer = sock.recvfrom(128)
                sock.sendto(peer[0].encode() if data == b"address" else data, peer)

    threading.Thread(target=datagrams, daemon=True).start()
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((TARGET, 443))
        sock.listen()
        while True:
            threading.Thread(target=serve, args=sock.accept(), daemon=True).start()


def client(persistent):
    with ExitStack() as stack:
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.settimeout(2)
        udp.connect((TARGET, 19302))
        tcp = stack.enter_context(socket.create_connection((TARGET, 443), 2))
        tls = stack.enter_context(ssl.create_default_context().wrap_socket(
            tcp, server_hostname="proxy.lab.test"))
        while True:
            tls.sendall(b"address")
            udp.send(b"address")
            print(tls.recv(64).decode(), udp.recv(64).decode(), flush=True)
            if not persistent or not sys.stdin.readline():
                return


def history():
    return json.loads(run(t.AGENT, "transparent", "history"))


def wait(path, limit=14):
    start = time.monotonic()
    while time.monotonic()-start < limit:
        state = history()
        if state["new_flows"] == path:
            print("PASS 106", path, state["history"][-1]["reason"],
                  round(time.monotonic()-start, 2), "s", state["last_probe"], flush=True)
            return state
        time.sleep(.15)
    raise AssertionError((path, state["new_flows"], state["last_probe"], state["history"][-1]))


def edit(revision, settings, reject=False):
    reply = sp.run([t.AGENT, "transparent", "revise", revision],
                   input=json.dumps(settings), text=True, capture_output=True, timeout=9)
    if reject:
        assert reply.returncode
    else:
        assert reply.returncode == 0, reply.stderr
        return json.loads(reply.stdout)


def traffic(want, network=t.LAN):
    actual = ns(network, sys.executable, __file__, "client")
    print("echo new TCP/UDP", actual, flush=True)
    assert actual == want+" "+want


def loss(*addresses):
    rules = "flush chain inet failure106 ingest\n"
    for addr in addresses:
        rules += ("add rule inet failure106 ingest ip daddr "+TARGET+
                  " ip saddr "+addr+" counter drop\n")
    ns(t.WAN, "nft", "-f", "-", data=rules)


def stop(lease):
    lease.terminate()
    assert lease.wait(15) == 0


def check(request, current, apply):
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    assert not HISTORY.exists()
    with ExitStack() as stack:
        other, policy = paths_lab.setup(stack)
        policy.update(seconds=165, recovery=BASE)
        paths_lab.synthetic(stack, current, apply)
        run("ip", "-n", t.WAN, "addr", "add", TARGET+"/32", "dev", "lo")
        stack.callback(run, "ip", "-n", t.WAN, "addr", "del", TARGET+"/32", "dev", "lo")
        ns(t.WAN, "nft", "-f", "-", data="""create table inet failure106
add chain inet failure106 ingest { type filter hook input priority -10; policy accept; }
""")
        stack.callback(ns, t.WAN, "nft", "delete", "table", "inet", "failure106")
        spawn(stack, t.WAN, sys.executable, __file__, "server")
        time.sleep(.6)
        traffic(t.DIRECT, other)
        traffic(t.DIRECT)
        before = run("nft", "-s", "list", "ruleset")
        stack.callback(HISTORY.unlink, missing_ok=True)
        t.request(dict(policy, recovery=dict(BASE, order=["direct", "direct"])), "preview", reject=True)
        lease, _ = t.start(policy)
        try:
            assert history()["new_flows"] == "block"
            first = wait("proxy")
            assert all(first["last_probe"].values())
            traffic(t.VIA)
            traffic(t.DIRECT, other)
            # Single failed rounds must not cause failover.
            for _ in range(2):
                loss(t.VIA)
                until = time.monotonic()+6
                while history()["last_probe"]["proxy"]:
                    assert time.monotonic() < until
                    time.sleep(.1)
                loss()
                time.sleep(2)
                assert history()["last_probe"]["proxy"]
                assert history()["history"] == first["history"]
            print("PASS 106 two short outages, no flapping")
            loss(t.DIRECT)
            time.sleep(4)
            assert history()["new_flows"] == "proxy"
            assert not history()["last_probe"]["direct"]
            traffic(t.VIA)
            loss()
            time.sleep(3)
            loss(t.VIA)
            wait("direct")
            traffic(t.DIRECT)
            old = sp.Popen(["ip", "netns", "exec", t.LAN, sys.executable, __file__, "keep"],
                           text=True, stdin=sp.PIPE, stdout=sp.PIPE)
            try:
                assert old.stdout.readline().strip() == t.DIRECT+" "+t.DIRECT
                loss()
                wait("proxy")
                traffic(t.VIA)
                old.stdin.write("\n")
                old.stdin.flush()
                assert old.stdout.readline().strip() == t.DIRECT+" "+t.DIRECT
                print("PASS 106 existing TCP and UDP pinned to direct after return")
            finally:
                old.terminate()
                old.wait(5)
            loss(t.VIA, t.DIRECT)
            failed = wait("block")
            assert not any(failed["last_probe"].values())
            loss()
            assert t.packet(t.CLIENT, TARGET, "udp", 19302) == "blocked"
            wait("proxy")
            traffic(t.VIA)
            # Edit during an outstanding, deliberately slow round.
            loss(t.VIA)
            time.sleep(1.3)
            updated = dict(BASE, order=["zapret", "direct"])
            rev = edit(first["revision"], updated)
            edit(first["revision"], BASE, True)
            assert rev != first["revision"]
            assert wait("zapret")["revision"] == rev
            traffic(t.DIRECT)
            assert "packets 0 bytes 0" not in run("nft", "list", "chain", "inet", "b5_transparent", "assisted")
            loss()
            edit(rev, BASE)
            wait("proxy")
            print("PASS 106 CAS, pending probe invalidated, assisted and restored")
        finally:
            stop(lease)
        prior = history()["history"]
        assert not HISTORY.stat().st_mode & 0o077
        assert before == run("nft", "-s", "list", "ruleset")
        lease, _ = t.start(policy)
        try:
            assert history()["history"][:-1] == prior
            assert history()["last_probe"] is None
            wait("proxy")
            traffic(t.VIA)
            print("PASS 106 history survives restart, confirmed again")
        finally:
            stop(lease)
        assert before == run("nft", "-s", "list", "ruleset")
        traffic(t.DIRECT)


if __name__ == "__main__":
    if sys.argv[1] == "server":
        server()
    else:
        client(sys.argv[1] == "keep")
