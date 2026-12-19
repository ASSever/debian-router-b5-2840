"""Debian 13 KVM release fixture only. See docs/transparent-proxy.md."""
import asyncio
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

import transparent_lab as t
from tun_lab import ns, run, spawn

CLIENT6 = "2001:db8:64:1::100"
VIA6 = "2001:db8:64:2::1"
TARGETS6 = ["2001:db8:99::" + str(i) for i in range(2, 5)]


async def quic(server):
    from aioquic.asyncio import connect, serve
    from aioquic.quic.configuration import QuicConfiguration

    cfg = QuicConfiguration(is_client=not server, alpn_protocols=["b5"])
    cert = "/root/lab96/lab.crt"
    if server:
        async def echo(reader, writer):
            writer.write(await reader.read())
            writer.write_eof()

        cfg.load_cert_chain(cert, "/root/lab96/lab.key")
        await serve(t.TARGETS[0], 9443, configuration=cfg,
                    stream_handler=lambda r, w: asyncio.create_task(echo(r, w)))
        await asyncio.Event().wait()
    else:
        cfg.load_verify_locations(cert)
        cfg.server_name = "proxy.lab.test"
        async with connect(t.TARGETS[0], 9443, configuration=cfg) as conn:
            reader, writer = await conn.create_stream()
            data = b"quic" * 1024
            writer.write(data)
            writer.write_eof()
            assert await reader.read() == data
            print("ok")


def check(stack, select_hysteria):
    if os.getuid() or run("systemd-detect-virt", "--vm") != "kvm":
        raise RuntimeError("requires root in the release VM")
    for name in (t.LAN, t.WAN):
        ns(name, "ip", "link", "show", "peer")

    def add(prefix, action, *spec):
        run(*prefix, action, "add", *spec)
        stack.callback(run, *prefix, action, "del", *spec)

    add(["ip"], "addr", t.VIA+"/32", "dev", "enp1s0")
    add(["ip"], "route", "198.51.100.0/24", "via", "100.76.10.1", "dev", "enp1s0")
    add(["ip", "-6"], "route", "2001:db8:99::/64", "via", "2001:db8:64:2::2",
        "dev", "enp1s0", "onlink")
    for addr in t.TARGETS + TARGETS6:
        add(["ip", "-n", t.WAN], "addr", addr+("/128" if ":" in addr else "/32"), "dev", "lo")
        for proto in ["tcp", "udp"]:
            spawn(stack, t.WAN, sys.executable, t.LAB, "echo", addr, proto, "9012")
    spawn(stack, t.WAN, sys.executable, __file__, "server")
    mac = json.loads(run("ip", "-n", t.LAN, "-j", "link", "show", "peer"))[0]["address"]
    policy = dict(t.POLICY, seconds=120, dual=dict(client=CLIENT6, proxy=TARGETS6[0],
                                                 block=TARGETS6[1], mac=mac))
    time.sleep(1)
    denied = sp.run([t.AGENT, "transparent", "preview"], input=json.dumps(policy),
                    text=True, capture_output=True, timeout=10)
    assert denied.returncode and "unsupported_dual_outbound" in denied.stderr, denied.stderr
    select_hysteria()
    print("PASS unsupported VLESS declined, selected Hysteria2")
    run("ip", "-6", "rule", "add", "pref", "24170", "lookup", "main")
    try:
        t.request(policy, "preview", reject=True)
    finally:
        run("ip", "-6", "rule", "del", "pref", "24170", "lookup", "main")
    before = run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    families = [(t.CLIENT, t.TARGETS, t.VIA), (CLIENT6, TARGETS6, VIA6)]
    for src, targets, _ in families:
        for proto in ["tcp", "udp"]:
            assert t.packet(src, targets[0], proto, 9012) == (src if ":" in src else t.DIRECT)
    lease, worker = t.start(policy)
    try:
        assert run("cat", "/sys/class/net/b5tun/mtu") == "1400"
        for src, targets, via in families:
            for proto in ["tcp", "udp"]:
                actual = t.packet(src, targets[0], proto, 9012)
                print("echo", src, proto, actual)
                assert actual == via
                assert t.packet(src, targets[1], proto, 9012) == "blocked"
            assert t.packet(src, targets[2], "udp", 9012) == "blocked"
        assert ns(t.LAN, sys.executable, __file__, "client") == "ok"
        print("PASS TCP/UDP v4+v6, drop, authenticated QUIC stream 4096 bytes")
        aliases = json.loads(run("ip", "-n", t.LAN, "-j", "-6", "addr", "show", "peer"))
        alias = next(a["local"] for a in aliases[0]["addr_info"]
                     if a["scope"] == "global" and a["local"] != CLIENT6)
        assert t.packet(alias, TARGETS6[0], "udp", 9012) == "blocked"
        run("nft", "-f", "-", data="""create table inet lab_observe
add chain inet lab_observe forward { type filter hook forward priority 100; policy accept; }
add rule inet lab_observe forward iifname "enp2s0" oifname "enp1s0" ip daddr 198.51.100.2 counter
add rule inet lab_observe forward iifname "enp2s0" oifname "enp1s0" ip6 daddr 2001:db8:99::2 counter
""")
        stack.callback(run, "nft", "delete", "table", "inet", "lab_observe")
        # Break only the synthetic server path without bringing the TUN down.
        run("nft", "-f", "-", data="""create table inet lab_hy2_loss
add chain inet lab_hy2_loss out { type filter hook output priority -10; policy accept; }
add rule inet lab_hy2_loss out ip daddr 127.0.0.1 udp dport 19231 counter drop
""")
        try:
            for src, targets, _ in families:
                for proto in ["tcp", "udp"]:
                    result = ns(t.LAN, sys.executable, __file__, "loss", src, targets[0], proto)
                    print("outage", src, proto, result or "EOF")
                    assert result in ("blocked", "")
            assert re.search(r"packets [1-9]", run("nft", "list", "table", "inet", "lab_hy2_loss"))
        finally:
            run("nft", "delete", "table", "inet", "lab_hy2_loss")
        print("PASS IPv6 alias denied and upstream loss with TUN up")
        ns(t.LAN, sys.executable, __file__, "burst")
        time.sleep(1)
        counters = run("nft", "list", "chain", "inet", "b5_transparent", "select")
        assert re.search(r"ct count over 128 counter packets [1-9]", counters), counters
        print("PASS 160 UDP sockets hit conntrack guard")
        proc = Path("/proc") / str(worker)
        ticks = sum(map(int, (proc/"stat").read_text().split()[13:15]))
        peak = next(s for s in (proc/"status").read_text().splitlines() if s.startswith("VmHWM"))
        print("worker", peak, "CPU ticks", ticks)
        os.kill(worker, 15)
        time.sleep(.5)
        for src, targets, _ in families:
            for proto in ["tcp", "udp"]:
                result = ns(t.LAN, sys.executable, __file__, "loss", src, targets[0], proto)
                print("worker down", src, proto, result or "EOF")
                assert result in ("blocked", "")
        witness = run("nft", "list", "chain", "inet", "lab_observe", "forward")
        assert witness.count("counter packets 0 bytes 0") == 2, witness
    finally:
        lease.terminate()
        assert lease.wait(12) == 0
    for family in ("-4", "-6"):
        assert "24170" not in run("ip", family, "rule")
    assert before == run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    tcp, _ = t.start(t.POLICY)
    try:
        assert t.packet(t.CLIENT, t.TARGETS[0], "tcp", 9012) == t.VIA
        assert t.packet(t.CLIENT, t.TARGETS[0], "udp", 9012) == t.DIRECT
        assert t.packet(CLIENT6, TARGETS6[0], "tcp", 9012) == CLIENT6
        witness = run("nft", "list", "chain", "inet", "lab_observe", "forward")
        assert len(re.findall(r"counter packets [1-9]", witness)) == 2, witness
        print("PASS direct counters zero on loss, both positive after rollback")
    finally:
        tcp.terminate()
        assert tcp.wait(12) == 0
    print("PASS dual fail-closed and rollback via fresh TCP revision")


if __name__ == "__main__":
    if sys.argv[1] == "loss":
        from tun_lab import probe
        try:
            probe(sys.argv[3], sys.argv[4], 9012, sys.argv[2])
        except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
            print("blocked")
    elif sys.argv[1] == "burst":
        with t.ExitStack() as stack:
            for _ in range(160):
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sock.bind((t.CLIENT, 0))
                sock.sendto(b"probe", (t.TARGETS[0], 9012))
            time.sleep(.5)
    else:
        asyncio.run(quic(sys.argv[1] == "server"))
