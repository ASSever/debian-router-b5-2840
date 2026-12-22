"""WireGuard and synthetic SOCKS throughput. Only the disposable project KVM guest."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import performance_lab as bench

lab = bench.lab
BOX = "/opt/debian-router-b5-2840/sing-box/1.14.4/sing-box"
TUNNEL = {4: "198.18.44.2", 6: "2001:db8:44::2"}
LISTENERS = {4: "198.18.3.1", 6: "2001:db8:3::1"}


def wireguard():
    # Keep both ephemeral private keys off command lines, disk and stderr.
    keys = [lab.run("wg", "genkey") for _ in range(2)]
    public = [lab.run("wg", "pubkey", input=k+"\n") for k in keys]
    for i, role in enumerate(("router", "server")):
        lab.run("ip", "link", "add", "wg144", "type", "wireguard", ns=role)
        allowed = ("198.18.44.2/32,2001:db8:44::2/128" if i == 0
                   else "198.18.3.0/24,2001:db8:3::/64")
        config = (f"[Interface]\nPrivateKey = {keys[i]}\nListenPort = 51444\n"
                  f"[Peer]\nPublicKey = {public[1-i]}\nAllowedIPs = {allowed}\n")
        if i == 0:
            config += "Endpoint = 198.18.2.2:51444\n"
        lab.run("wg", "setconf", "wg144", "/dev/stdin", ns=role, input=config, stderr=sp.DEVNULL)
        lab.run("ip", "link", "set", "wg144", "up", ns=role)
        lab.run("ip", "addr", "add", f"198.18.44.{i+1}/24", "dev", "wg144", ns=role)
        lab.run("ip", "addr", "add", f"2001:db8:44::{i+1}/64", "dev", "wg144", "nodad", ns=role)
    for prefix in ("198.18.3.0/24", "2001:db8:3::/64"):
        lab.run("ip", "route", "add", prefix, "dev", "wg144", ns="server")


def start_box(stack, role, **config):
    config["log"] = {"disabled": True}
    job = stack.enter_context(bench.process(role, BOX, "run", "-c", "/dev/stdin", "-D", "/tmp",
                                           stdin=sp.PIPE))
    job.stdin.write(json.dumps(config).encode())
    job.stdin.close()
    time.sleep(.45)
    if job.poll() is not None:
        raise RuntimeError("isolated proxy process exited")


def proxy(stack):
    start_box(stack, "server",
              inbounds=[dict(type="socks", listen="198.18.2.2", listen_port=1080)],
              outbounds=[dict(type="direct")])
    inbound = []
    rules = []
    for version, ip in LISTENERS.items():
        tag = f"listener{version}"
        inbound.append(dict(type="direct", tag=tag, listen=ip, listen_port=5201))
        rules.append(dict(inbound=[tag], action="route", outbound="test",
                          override_address=bench.TARGETS[version], override_port=5201))
    start_box(stack, "router", inbounds=inbound, route=dict(rules=rules),
              outbounds=[dict(type="socks", tag="test", server="198.18.2.2", server_port=1080)])
    for chain in ("input", "output"):
        lab.router("nft", f"add chain inet measured {chain} {{ type filter hook {chain} priority filter; }}")
        direction = 'iifname' if chain == "input" else 'oifname'
        lab.router("nft", f'add rule inet measured {chain} {direction} "enp1s0" ct state established counter')


def series(profile):
    vpn = profile.startswith("wg")
    shaped = profile.endswith("-cake")
    with lab.topology(shared=True), ExitStack() as stack:
        original = lab.router("tc", "-j", "qdisc", "show")
        bench.configure("cake" if shaped else "direct")
        stack.callback(lab.stop)
        if vpn:
            wireguard()
            stack.callback(lab.router, "ip", "link", "del", "wg144")
        else:
            proxy(stack)
        for repeat in range(1, 4):
            for family in bench.TARGETS:
                for reverse in (False, True):
                    for size in ([0] if shaped else [0, 1200]):
                        chain = "transit" if vpn else ("input" if reverse else "output")
                        bench.measure(profile, family, reverse, 1, size, repeat,
                                      endpoint=None if vpn else LISTENERS[family], chain=chain,
                                      target=TUNNEL[family] if vpn else None)
        stack.close()
        if lab.router("tc", "-j", "qdisc", "show") != original:
            raise RuntimeError("router queues differ after cleanup")


if __name__ == "__main__":
    bench.require_vm()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated", choices=("proxy", "wg", "wg-cake", "proxy-cake"), required=True)
    series(parser.parse_args().isolated)
