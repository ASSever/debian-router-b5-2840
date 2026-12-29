"""Disposable managed Proxy fixture. Only the child can write network state."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import socket
import subprocess as sp
import sys
import time

import path_sources_lab as lab
from tun_lab import BOX, LAN, TARGET, WAN, echo, ns, run, socket_for, spawn

ROOT = Path("/var/lib/debian-router-agent")
CLI = [lab.AGENT, "transparent", "service"]
SELECT = ["192.0.2.100", "2001:db8:1::100"]
CONTROL = ["192.0.2.101", "2001:db8:1::101"]
DEST = ["198.18.197.2", "2001:db8:44::2"]
BLOCK = ["198.18.197.3", "2001:db8:44::3"]
PORT = 9012
POLICY = dict(policy=dict(group="lab", seconds=0, client=SELECT[0], proxy=DEST[0], block=BLOCK[0],
                          dual=dict(mac=lab.A, client=SELECT[1], proxy=DEST[1], block=BLOCK[1])))


def command(*args, data=None, deny=False):
    r = sp.run(CLI + list(args), input=json.dumps(data), text=True, capture_output=True, timeout=14)
    if deny:
        assert r.returncode, args
        return
    assert r.returncode == 0, (args, r.stderr)
    return json.loads(r.stdout) if r.stdout else None


def synthetic(directory, outgoing):
    key, cert = directory / "key", directory / "cert"
    sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=proxy.lab.test", "-addext",
            "subjectAltName=DNS:proxy.lab.test"], check=True, stderr=sp.DEVNULL)
    secret = secrets.token_urlsafe(32)
    server = dict(log=dict(disabled=True),
                  inbounds=[dict(type="hysteria2", listen="127.0.0.1", listen_port=24197,
                                 users=[dict(name="fixture", password=secret)],
                                 tls=dict(enabled=True, certificate_path=str(cert), key_path=str(key)))],
                  outbounds=[dict(type="direct", inet4_bind_address=outgoing[0], inet6_bind_address=outgoing[1])])
    (directory / "server").write_text(json.dumps(server))
    return dict(log=dict(disabled=True),
                inbounds=[dict(type="mixed", listen="127.0.0.1", listen_port=11080)],
                outbounds=[dict(type="hysteria2", tag="peer", server="127.0.0.1", server_port=24197,
                                password=secret, tls=dict(enabled=True, server_name="proxy.lab.test",
                                                          certificate=[cert.read_text()])),
                           dict(type="selector", tag="group-lab", outbounds=["peer"], default="peer")],
                route=dict(final="group-lab"))


def explicit(target):
    with socket.create_connection(("127.0.0.1", 11080), timeout=3) as sock:
        host = f"[{target}]" if ":" in target else target
        sock.sendall(f"CONNECT {host}:{PORT} HTTP/1.1\r\nHost: {host}:{PORT}\r\n\r\n".encode())
        assert b" 200 " in sock.recv(2048)
        sock.sendall(b"probe")
        return sock.recv(128).decode()


def socks(target):
    with socket.create_connection(("127.0.0.1", 11080), timeout=3) as sock:
        sock.sendall(bytes.fromhex("050100"))
        assert sock.recv(2, socket.MSG_WAITALL) == bytes.fromhex("0500")
        ipv6 = ":" in target
        address = socket.inet_pton(socket.AF_INET6 if ipv6 else socket.AF_INET, target)
        sock.sendall(bytes([5, 1, 0, 4 if ipv6 else 1]) + address + PORT.to_bytes(2, "big"))
        reply = sock.recv(4, socket.MSG_WAITALL)
        assert reply[:3] == bytes([5, 0, 0])
        sock.recv({1: 4, 4: 16}[reply[3]] + 2, socket.MSG_WAITALL)
        sock.sendall(b"probe")
        return sock.recv(128).decode()


def process(stack, *args):
    child = sp.Popen(args, stdout=sp.DEVNULL)
    stack.callback(lab.stop, child)
    return child


def setup(stack):
    original = os.stat("/run").st_dev
    lab.sandbox()
    run("mount", "-t", "tmpfs", "-o", "mode=0700,nosuid,nodev,noexec,size=8m", "tmpfs", ROOT)
    assert not list(ROOT.iterdir())
    assert os.stat("/run").st_dev != original and not Path("/run/lock").exists()
    Path("/run/lock").mkdir()
    Path("/run/lock/debian-router-install.lock").touch()
    for before, after in [("blue", "enp2s0"), ("exit", "enp1s0")]:
        run("ip", "link", "set", before, "down")
        run("ip", "link", "set", before, "name", after)
        run("ip", "link", "set", after, "up")
    for addr, iface in [(LAN[1], "enp2s0"), (WAN[1], "enp1s0")]:
        if addr not in run("ip", "-6", "addr", "show", iface):
            run("ip", "-6", "addr", "add", addr + "/64", "dev", iface, "nodad")
    lab.configure("a", SELECT, LAN)
    lab.configure("b", CONTROL, LAN)
    for i, gateway in enumerate(TARGET):
        for addr in [DEST[i], BLOCK[i]]:
            ns("server", "ip", "addr", "add", addr + ("/128" if i else "/32"), "dev", "lo")
            run("ip", "route", "add", addr, "via", gateway)
            for proto in ["tcp", "udp"]:
                spawn(stack, "server", sys.executable, "-B", __file__, "echo", addr, proto)
    run("nft", "-f", "-", data='''delete table inet b5_sources
table inet debian_router_edge {
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "enp2s0" oifname "enp1s0" counter accept
  iifname "enp2s0" counter drop
 }
}
''')
    ns("server", "nft", "-f", "-", data=f"""table inet watch {{
 chain input {{ type filter hook input priority -10; policy accept;
  ip saddr {SELECT[0]} meta l4proto {{ tcp, udp }} th dport {PORT} counter
  ip6 saddr {SELECT[1]} meta l4proto {{ tcp, udp }} th dport {PORT} counter
 }}
}}
""")
    root = ROOT / "proxy-routing"
    gen = root / "generation-197"
    gen.mkdir(parents=True)
    (root / "active").symlink_to(gen.name)
    cfg = synthetic(ROOT, WAN)
    config = gen / "config.json"
    config.write_text(json.dumps(cfg))
    process(stack, BOX, "run", "-c", ROOT / "server")
    proxy = process(stack, BOX, "run", "-c", config)
    lab.wait_for(lambda: "tentative" not in run("ip", "-6", "addr", "show"))
    for name in ("a", "b"):
        for addr in DEST:
            ns(name, "ping", "-c", "1", "-W", "3", addr)
    assert proxy.poll() is None
    return proxy


def counts():
    data = ns("server", "nft", "list", "table", "inet", "watch")
    a, b = map(int, re.findall(r"counter packets (\d+)", data))
    return a, b


def probe(dest, proto, src):
    with socket_for(dest, proto) as sock:
        sock.settimeout(.75)
        sock.bind((src, 0))
        try:
            sock.connect((dest, PORT))
            sock.send(b"controlled")
            print(sock.recv(128).decode() or "blocked")
        except (TimeoutError, ConnectionError):
            print("blocked")


def matrix(mode):
    for i, dst in enumerate(DEST):
        for proto in ("tcp", "udp"):
            for name, src, want in [("a", SELECT[i], {"via": WAN[i], "down": "blocked",
                                                       "off": SELECT[i]}[mode]), ("b", CONTROL[i], CONTROL[i])]:
                got = ns(name, sys.executable, "-B", __file__, "probe", dst, proto, src)
                assert got == want, (mode, name, dst, proto, got)
        assert explicit(dst) == socks(dst) == WAN[i]
    print("PASS", mode, "4 selected, 4 controls, 4 explicit, direct counters", counts(), flush=True)


def resources(pid):
    proc = Path("/proc") / str(pid)
    hwm = next(line for line in (proc/"status").read_text().splitlines() if line.startswith("VmHWM"))
    return [int(hwm.split()[1]), sum(map(int, (proc/"stat").read_text().split()[13:15]))]


def conditional(stack, base):
    import path_domains_lab as dns
    candidate = dict(POLICY, source="group:family", domain="*.ok.lab.test")
    rev = command("preview", data=candidate)["revision"]
    command("confirm", rev, data=candidate)
    proc = process(stack, *CLI, "run")
    lab.wait_for(lambda: command("status")["ready"])
    assert not command("status")["bound"]
    server = process(stack, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts",
                     "--no-resolv", "--bind-interfaces", "--interface=enp2s0", "--except-interface=lo",
                     "--user=root", "--group=root", "--local=/lab.test/", "--pid-file=/run/managed.pid",
                     "--host-record=" + dns.ENTRY + "," + ",".join(DEST) + ",5")
    lab.wait_for(Path("/run/managed.pid").exists)
    replies = dns.both("a")
    key = "enp2s0/" + lab.A
    for reply in replies:
        reply["key"] = key
    snap = lab.example()
    snap.update(profiles=[], rules=[], dns=dict(mode="managed", complete=True, replies=replies))
    now = int(time.time())
    snap["sources"].update(ingress="enp2s0", at=now, observations=[
        dict(key=key, ip=addr, origin="ndp" if ":" in addr else "arp", seen=now, until=now+45)
        for addr in SELECT], groups=[dict(id="family", name="Lab", members=[key])])
    command("refresh", rev, data=snap)
    command("refresh", rev, data=snap, deny=True)
    assert command("status")["bound"]
    matrix("via")
    time.sleep(5)
    status = command("status")
    assert status["ready"] and not status["bound"]
    matrix("down")
    assert counts() == base
    lab.stop(server)
    lab.stop(proc)
    command("release", rev, "confirm-isolated")
    print("PASS group, A/AAAA, reject replay, TTL expired without stopping worker")


def exercise(stack, duration):
    proxy = setup(stack)
    edge = run("nft", "-s", "list", "ruleset")
    rules = [run("ip", af, "rule") for af in ["-4", "-6"]]
    matrix("off")
    base = counts()
    assert min(base) > 0
    config = ROOT / "proxy-routing/active/config.json"
    src = config.read_text()
    config.write_text(src.replace('"type": "hysteria2"', '"type": "vless"'))
    command("preview", data=POLICY, deny=True)
    config.write_text(src)
    before = {p: p.stat().st_mtime_ns for p in ROOT.rglob("*")}
    rev = command("preview", data=POLICY)["revision"]
    assert not command("status")["confirmed"]
    assert edge == run("nft", "-s", "list", "ruleset")
    assert before == {p: p.stat().st_mtime_ns for p in ROOT.rglob("*")}
    assert not Path("/run/b5-transparent.lock").exists()
    command("confirm", "0"*64, data=POLICY, deny=True)
    assert edge == run("nft", "-s", "list", "ruleset") and not command("status")["confirmed"]
    for _ in range(2):
        command("confirm", rev, data=POLICY)
    assert command("status")["shield"]
    if duration < 0:
        # Reconstruct interruption after shield, before atomic publication.
        assert socket.gethostname() == "b5-step96"
        grant = ROOT/"managed-proxy.json"
        grant.unlink()
        assert not command("status")["confirmed"]
        matrix("down")
        command("confirm", rev, data=POLICY)
        # A foreign verdict must not pass for an intact boot barrier.
        run("nft", "insert", "rule", "inet", "b5_proxy_lock", "guard", "drop")
        command("shield", deny=True)
        assert not command("status")["shield"]
        rule = run("nft", "-a", "list", "chain", "inet", "b5_proxy_lock", "guard")
        handle, = re.findall(r"^\s*drop # handle (\d+)$", rule, re.M)
        run("nft", "delete", "rule", "inet", "b5_proxy_lock", "guard", "handle", handle)
        assert command("status")["shield"]
        config.write_text(src.replace('"server_port": 24197', '"server_port": 24196'))
        command("run", deny=True)
        config.write_text(src)
        print("PASS interrupted confirmation, malformed guard and changed generation")
    matrix("down")

    def start():
        worker = process(stack, *CLI, "run")
        def ready():
            assert worker.poll() is None
            return command("status")["ready"]
        lab.wait_for(ready)
        pid, = [
            int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit() and (p/"comm").read_text().strip() == "sing-box"
            and int((p/"stat").read_text().split()[3]) == worker.pid]
        return worker, pid

    service, pid = start()
    begin = time.monotonic()
    matrix("via")
    command("run", deny=True)
    command("release", rev, "confirm-isolated", deny=True)
    while time.monotonic()-begin < duration:
        time.sleep(min(60, max(0, duration+1-(time.monotonic()-begin))))
        matrix("via")
    print("PASS elapsed", round(time.monotonic()-begin, 2), "peak KiB/cpu ticks", resources(service.pid), resources(pid))
    os.kill(pid, signal.SIGKILL)
    assert service.wait(12) != 0
    matrix("down")
    run("ip", "link", "add", "b5tun", "type", "dummy")
    command("run", deny=True)
    matrix("down")
    run("ip", "link", "del", "b5tun")
    service, _ = start()
    matrix("via")
    service.kill()
    service.wait(5)
    command("cleanup")
    matrix("down")
    service, _ = start()
    matrix("via")
    lab.stop(service)
    assert service.returncode == 0 and not command("status")["ready"]
    matrix("down")
    assert counts() == base
    command("release", rev, "wrong", deny=True)
    if duration < 0:
        # Simulate the remaining durable intent after a torn withdrawal.
        grant = ROOT/"managed-proxy.json"
        body = grant.read_bytes()
        command("release", rev, "confirm-isolated")
        grant.write_bytes(body)
        command("shield")
        assert command("status")["shield"]
        matrix("down")
    command("release", rev, "confirm-isolated")
    assert not command("status")["confirmed"]
    conditional(stack, base)
    assert edge == run("nft", "-s", "list", "ruleset")
    after = [run("ip", af, "rule") for af in ["-4", "-6"]]
    assert rules == after, (rules, after)
    assert not Path("/sys/class/net/b5tun").exists()
    matrix("off")
    assert all(x > y for x, y in zip(counts(), base)) and proxy.poll() is None
    print("PASS independent worker, busy link, supervisor loss, restart, original rules, direct positive controls")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    args = sys.argv[1:]
    if args[0] == "echo":
        echo(*args[1:], PORT)
    elif args[0] == "probe":
        probe(*args[1:])
    elif args[0] == "child":
        with ExitStack() as stack:
            exercise(stack, int(args[1]))
    else:
        assert args in (["quick"], ["long"], ["interrupt"]) and os.getpid() != 1
        if args == ["interrupt"]:
            assert run("systemd-detect-virt") == "kvm" and socket.gethostname() == "b5-step96"
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "child",
                {"long": "905", "interrupt": "-1", "quick": "0"}[args[0]]], check=True, timeout=1050)
