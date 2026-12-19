"""Disposable Debian 13 VM only. No changes in the initial network namespace."""
import errno
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

BOX = "/opt/debian-router-b5-2840/sing-box/1.14.4/sing-box"
MARKS = dict(probe=0x01000000, zapret=0x02000000, pbr=0x0c000000,
             tun=0x10000000, nfqws=0x40000000)
MARK = hex(MARKS["tun"])
TABLE = "24170"
LAN = ["192.0.2.1", "2001:db8:1::1"]
WAN = ["198.51.100.1", "2001:db8:2::1"]
TARGET = ["198.51.100.2", "2001:db8:2::2"]


def run(*args, data=None):
    return sp.check_output(args, text=True, input=data, timeout=10).strip()


def ns(name, *args, **kw):
    return run("ip", "netns", "exec", name, *args, **kw)


def spawn(stack, name, *args):
    child = sp.Popen(["ip", "netns", "exec", name, *args])
    def stop():
        child.terminate()
        try:
            child.wait(5)
        except sp.TimeoutExpired:
            child.kill()
            child.wait(5)
    stack.callback(stop)
    return child


def socket_for(host, proto):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                      socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(2)
    return s


def echo(host, proto, port):
    with socket_for(host, proto) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(None)
        s.bind((host, port))
        if proto == "tcp":
            s.listen()
        while True:
            if proto == "tcp":
                conn, peer = s.accept()
                with conn:
                    conn.recv(128)
                    conn.sendall(peer[0].encode())
            else:
                _, peer = s.recvfrom(128)
                s.sendto(peer[0].encode(), peer)


def probe(host, proto, port, src):
    with socket_for(host, proto) as s:
        s.bind((src, 0))
        try:
            s.connect((host, port))
            s.send(b"probe")
            print(s.recv(128).decode())
        except OSError as err:
            if not isinstance(err, TimeoutError) and err.errno not in (errno.EHOSTUNREACH, errno.ENETUNREACH):
                raise
            print("blocked")


def link(router, peer, dev, addresses, others):
    run("ip", "-n", router, "link", "add", dev, "type", "veth",
        "peer", "name", "eth0", "netns", peer)
    for name, iface, ips in [(router, dev, addresses), (peer, "eth0", others)]:
        ns(name, "ip", "link", "set", iface, "up")
        for host in ips:
            if ":" in host:
                ns(name, "ip", "addr", "add", host+"/64", "dev", iface, "nodad")
            else:
                ns(name, "ip", "addr", "add", host+"/24", "dev", iface)
    for host in addresses:
        ns(peer, "ip", "route", "add", "default", "via", host)


def main(stack, tmp):
    if os.getuid() or run("systemd-detect-virt", "--vm") != "kvm" or not Path("/etc/debian_version").read_text().startswith("13."):
        raise SystemExit("requires a disposable Debian 13 KVM guest and root")
    used = 0
    for mask in MARKS.values():
        assert not used & mask
        used |= mask
    assert "sing-box version 1.14.4" in run(BOX, "version").splitlines()
    router, client, wan = [f"tun-{os.getpid()}-{n}" for n in ("r", "c", "w")]
    for name in (router, client, wan):
        run("ip", "netns", "add", name)
        stack.callback(run, "ip", "netns", "del", name)
        ns(name, "ip", "link", "set", "lo", "up")
    selected = ["192.0.2.2", "2001:db8:1::2"]
    control = ["192.0.2.3", "2001:db8:1::3"]
    link(router, client, "lan", LAN, selected+control)
    link(router, wan, "wan", WAN, TARGET)
    for addr in TARGET:
        ns(router, "ip", "route", "add", "default", "via", addr)
    ns(router, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
       "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
    ns(router, "nft", "-f", "-", data="""table inet lab_guard {
 chain input { type filter hook input priority filter; policy accept;
  iifname "wan" ct state established,related accept
  iifname "wan" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  iifname "wan" counter drop
 }
}
""")
    for addr in TARGET:
        for proto in ["tcp", "udp"]:
            spawn(stack, wan, sys.executable, __file__, "echo", addr, proto, "9000")
    for port in ["22", "8443"]:
        spawn(stack, router, sys.executable, __file__, "echo", WAN[0], "tcp", port)
    time.sleep(.5)

    def test(name, dst, proto, port, src, want):
        got = ns(name, sys.executable, __file__, "probe", dst, proto, str(port), src)
        assert got == want, (src, dst, proto, port, got, want)

    def paths(active):
        for i, dst in enumerate(TARGET):
            for proto in ["tcp", "udp"]:
                test(client, dst, proto, 9000, control[i], control[i])
                test(client, dst, proto, 9000, selected[i], WAN[i] if active else selected[i])
                test(router, dst, proto, 9000, WAN[i], WAN[i])
        print("PASS TCP/UDP v4/v6, selected + direct + router, TUN", active)

    # Establish both IPv6 neighbor entries before timing the two-second TCP probe.
    # This runs once, before the baseline. Never retry a policy or outage check.
    ns(client, "ping", "-6", "-I", control[1], "-c", "1", "-w", "6", TARGET[1])
    paths(False)
    cfg = {"inbounds": [{"type":"tun", "interface_name":"b5tun", "stack":"gvisor",
            "address":["172.30.255.1/30","fd00:100::1/126"], "mtu":1400,
            "auto_route":False, "auto_redirect":False, "dns_mode":"disabled"}],
           "outbounds":[{"type":"direct", "tag":"exit", "bind_interface":"wan"}]}
    path = str(Path(tmp)/"tun.json")
    Path(path).write_text(json.dumps(cfg))
    ns(router, BOX, "check", "-c", path)
    worker = spawn(stack, router, BOX, "run", "-c", path)
    for _ in range(60):
        if "b5tun" in ns(router, "ip", "-br", "link"):
            break
        time.sleep(.05)
    else:
        raise RuntimeError("TUN unavailable")
    for fam in ("-4", "-6"):
        ns(router, "ip", fam, "route", "add", "unreachable", "default", "metric", "32767", "table", TABLE)
        ns(router, "ip", fam, "route", "add", "default", "dev", "b5tun", "metric", "10", "table", TABLE)
        ns(router, "ip", fam, "rule", "add", "pref", TABLE, "fwmark", MARK+"/"+MARK, "lookup", TABLE)
    ns(router, "nft", "-f", "-", data=f"""table inet b5_tun {{
 chain select {{ type filter hook prerouting priority -151; policy accept;
  iifname != "lan" return
  fib daddr type local return
  meta l4proto {{ tcp, udp }} th dport {{ 22, 53, 67, 68, 546, 547, 8081, 8443 }} return
  ip saddr {selected[0]} ip daddr {TARGET[0]} meta l4proto {{ tcp, udp }} counter meta mark set meta mark | {MARK}
  ip6 saddr {selected[1]} ip6 daddr {TARGET[1]} meta l4proto {{ tcp, udp }} counter meta mark set meta mark | {MARK}
 }}
}}
""")
    paths(True)
    for port in [22, 8443]:
        test(client, WAN[0], "tcp", port, selected[0], selected[0])
        test(wan, WAN[0], "tcp", port, TARGET[0], "blocked")
    print("PASS WAN blocked, LAN management retained")
    print(ns(router, "nft", "list", "table", "inet", "b5_tun"))
    status = Path(f"/proc/{worker.pid}/status").read_text().splitlines()
    print("PASS tun", next(s for s in status if s.startswith("VmHWM:")),
          "CPU ticks", Path(f"/proc/{worker.pid}/stat").read_text().split()[13:15])
    ns(router, "ip", "link", "set", "b5tun", "down")
    for i, dst in enumerate(TARGET):
        test(client, dst, "tcp", 9000, selected[i], "blocked")
    assert worker.poll() is None
    print("PASS fail-closed with link down")
    worker.terminate()
    worker.wait(5)
    for i, dst in enumerate(TARGET):
        for proto in ["tcp", "udp"]:
            test(client, dst, proto, 9000, selected[i], "blocked")
    print("PASS fail-closed after TUN stop")
    ns(router, "nft", "delete", "table", "inet", "b5_tun")
    for fam in ("-4", "-6"):
        ns(router, "ip", fam, "rule", "del", "pref", TABLE, "fwmark", MARK+"/"+MARK, "lookup", TABLE)
        ns(router, "ip", fam, "route", "del", "unreachable", "default", "metric", "32767", "table", TABLE)
        assert TABLE not in ns(router, "ip", fam, "rule")
    assert "b5tun" not in ns(router, "ip", "-br", "link")
    paths(False)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        action, addr, proto, port, *args = sys.argv[1:]
        {"echo":echo, "probe":probe}[action](addr, proto, int(port), *args)
    else:
        with ExitStack() as stack, tempfile.TemporaryDirectory() as tmp:
            main(stack, tmp)
