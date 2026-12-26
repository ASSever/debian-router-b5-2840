#!/usr/bin/python3
"""Observe one isolated WAN link or one side of an unconfirmed role swap."""
import argparse
import asyncio
import json
import socket
import subprocess
import time
from collections import Counter


async def observe(duration, require_control, role_port):
    targets = ("100.76.10.100", "192.0.2.1", "2001:db8:64:2::1", "2001:db8:64:1::1")
    ports = (22, 8081, 8443, 18090)
    counts = Counter()
    opened = Counter()
    start = time.monotonic()

    async def probe(target, port):
        while time.monotonic() - start < duration:
            counts[target, port] += 1
            family = socket.AF_INET6 if ":" in target else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_STREAM) as conn:
                    if role_port:
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"peer\0")
                    conn.setblocking(False)
                    await asyncio.wait_for(asyncio.get_running_loop().sock_connect(
                        conn, (target, port)), timeout=0.15)
            except (OSError, asyncio.TimeoutError):
                pass
            else:
                opened[target, port] += 1
                if opened[target, port] == 1:
                    print("connected", target, port, round(time.monotonic() - start, 3), flush=True)
            await asyncio.sleep(0.05)

    print("observer ready", flush=True)
    await asyncio.gather(*(probe(host, port) for host in targets for port in ports))
    for host in targets:
        for port in ports:
            print(host, port, counts[host, port], "attempts", opened[host, port], "connections")
    if any(n for (_, port), n in opened.items() if port != 18090):
        raise SystemExit("Unexpected WAN management access")
    if require_control:
        # A port changing roles may have only one reachable address per family.
        groups = [targets[:2], targets[2:]] if role_port else [[host] for host in targets]
        if any(not any(opened[host, 18090] for host in group) for group in groups):
            raise SystemExit("Missing positive controls")
    print("PASS no management connections during observation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, required=True, choices=range(1, 601), metavar="1..600")
    parser.add_argument("--require-control", action="store_true")
    parser.add_argument("--role-port", choices=("A", "B"), help="observe portA or portB in the isolated lab")
    args = parser.parse_args()
    namespace = subprocess.check_output(["ip", "netns", "identify"], text=True).strip()
    expected = "port" + args.role_port if args.role_port else "outside150"
    devices = set(dict(socket.if_nameindex()).values())
    if args.role_port and devices == {"lo", "peer", "wg151"}:
        tunnel, = json.loads(subprocess.check_output(["ip", "-j", "-d", "link", "show", "dev", "wg151"]))
        if tunnel.get("linkinfo", {}).get("info_kind") == "wireguard":
            devices.remove("wg151")
    if namespace != expected or devices != {"lo", "peer"}:
        parser.error(f"requires isolated {expected} namespace with the lab interfaces")
    asyncio.run(observe(args.seconds, args.require_control, args.role_port))
