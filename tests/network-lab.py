#!/usr/bin/env python3
"""Reproduce the router's test topology in throwaway Linux namespaces."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import selectors
import socket
import ssl
import subprocess
import sys
import time
import urllib.request


SCRIPT = str(Path(__file__).resolve())
RUNTIME = Path("/run/b5-netlab")
SIDES = {
    "lan": ("192.0.2", "2001:db8:52:1"),
    "wan": ("198.51.100", "2001:db8:52:2"),
}
PORT = 18052
PROBE = b"b5-network-lab"


def run(*args, rules=None):
    return subprocess.run(
        args, check=True, text=True, stdout=subprocess.PIPE, input=rules, timeout=15
    ).stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ns_run(side, *args):
    return run("ip", "netns", "exec", side, *args)


@contextmanager
def worker(*args):
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


def configure_segment(side, ipv4, ipv6):
    router = "lab-" + side
    run("ip", "netns", "add", side)
    run("ip", "link", "add", router, "type", "veth", "peer", "name", "peer", "netns", side)
    run("ip", "link", "set", router, "up")
    ns_run(side, "ip", "link", "set", "lo", "up")
    ns_run(side, "ip", "link", "set", "peer", "up")
    if side == "lan":
        run("ip", "addr", "add", ipv4 + ".1/24", "dev", router)
    else:
        ns_run(side, "ip", "addr", "add", ipv4 + ".1/24", "dev", "peer")
    run("ip", "-6", "addr", "add", ipv6 + "::1/64", "dev", router, "nodad")
    ns_run(side, "ip", "-6", "addr", "add", ipv6 + "::2/64", "dev", "peer", "nodad")


def lease(stack, side, ipv4, server, client, on_client):
    prefix = ("ip", "netns", "exec", side) if side == "wan" else ()
    stack.enter_context(worker(
        *prefix, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv",
        "--no-hosts", "--bind-interfaces", "--interface=" + server, "--except-interface=lo",
        "--dhcp-authoritative", "--dhcp-range=" + f"{ipv4}.100,{ipv4}.100,5m",
        "--dhcp-option=option:router," + ipv4 + ".1",
        "--dhcp-option=option:dns-server," + ipv4 + ".1",
        "--address=/node.lab.test/" + ipv4 + ".1",
        "--dhcp-leasefile=" + str(RUNTIME / (side + ".leases")),
        "--pid-file=" + str(RUNTIME / (side + ".pid")),
    ))
    reply = on_client("udhcpc", "-i", client, "-q", "-n", "-t", "8", "-T", "1",
                      "-s", str(RUNTIME / "lease"))
    require(reply.split() == [ipv4 + ".100", ipv4 + ".1", ipv4 + ".1"], side + " DHCP lease")
    on_client("ip", "addr", "add", ipv4 + ".100/24", "dev", client)
    # Keep the router namespace without an IPv4 default route.
    if side == "lan":
        on_client("ip", "route", "add", "default", "via", ipv4 + ".1")
    dns = on_client("dig", "+short", "+tries=1", "+time=2", "@" + ipv4 + ".1", "node.lab.test", "A")
    require(dns.strip() == ipv4 + ".1", side + " DNS answer")
    print(f"PASS {side.upper()} DHCP and DNS", flush=True)


def echo():
    require(RUNTIME.is_dir(), "endpoint outside the private runtime")
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        for family, address in ((socket.AF_INET, "198.51.100.1"),
                                (socket.AF_INET6, "2001:db8:52:2::2")):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                endpoint = stack.enter_context(socket.socket(family, kind))
                endpoint.bind((address, PORT))
                if kind == socket.SOCK_STREAM:
                    endpoint.listen()
                selector.register(endpoint, selectors.EVENT_READ)
        (RUNTIME / "ready").touch()
        while True:
            for ready, _ in selector.select():
                endpoint = ready.fileobj
                if endpoint.type == socket.SOCK_DGRAM:
                    data, peer = endpoint.recvfrom(256)
                    if data == PROBE:
                        endpoint.sendto(peer[0].encode(), peer)
                else:
                    conn, peer = endpoint.accept()
                    with conn:
                        conn.settimeout(2)
                        if conn.makefile("rb").readline(256) == PROBE + b"\n":
                            conn.sendall(peer[0].encode())


def probe(address, protocol):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, kind) as sock:
        sock.settimeout(2)
        try:
            sock.connect((address, PORT))
            sock.sendall(PROBE + b"\n" if protocol == "tcp" else PROBE)
            print(sock.recv(256).decode())
        except TimeoutError:
            print("timeout")


def run_lan_probe(address, protocol):
    return ns_run("lan", sys.executable, SCRIPT, "_probe", address, protocol).strip()


def topology(host_namespaces, abort):
    require(os.getpid() == 1, "PID namespace required")
    own = [os.readlink("/proc/self/ns/" + kind) for kind in ("net", "mnt", "pid")]
    require(all(a != b for a, b in zip(own, host_namespaces, strict=True)), "namespace isolation")
    require([link["ifname"] for link in json.loads(run("ip", "-j", "link"))] == ["lo"],
            "unexpected interfaces in router namespace")
    require(not run("nft", "list", "tables").strip(), "unexpected nftables ownership")
    run("mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev,size=2m", "tmpfs", "/run")
    RUNTIME.mkdir(mode=0o700)
    hook = RUNTIME / "lease"
    hook.write_text('#!/bin/sh\nif [ "$1" = bound ]; then printf "%s\\n" "$ip $router $dns"; fi\n')
    hook.chmod(0o700)
    for side, (ipv4, ipv6) in SIDES.items():
        configure_segment(side, ipv4, ipv6)
    print("OWNED " + json.dumps(own + [
        ns_run(side, "readlink", "/proc/self/ns/net").strip() for side in SIDES
    ]), flush=True)
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    run("ip", "link", "set", "lo", "up")
    ns_run("lan", "ip", "-6", "route", "add", "2001:db8:52:2::/64", "via", "2001:db8:52:1::1")
    ns_run("wan", "ip", "-6", "route", "add", "2001:db8:52:1::/64", "via", "2001:db8:52:2::1")
    run("nft", "-f", "-", rules="""
        table inet b5_netlab_filter {
            chain forward {
                type filter hook forward priority filter; policy drop;
                ct state established,related accept
                iifname "lab-lan" oifname "lab-wan" accept
            }
        }
        table ip b5_netlab_nat {
            chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                ip saddr 192.0.2.0/24 oifname "lab-wan" masquerade
            }
        }
    """)
    with ExitStack() as stack:
        for side, (ipv4, _) in SIDES.items():
            if side == "lan":
                on_client = lambda *args: ns_run("lan", *args)
                lease(stack, side, ipv4, "lab-lan", "peer", on_client)
            else:
                lease(stack, side, ipv4, "peer", "lab-wan", run)
        endpoint = stack.enter_context(worker(
            "ip", "netns", "exec", "wan", sys.executable, SCRIPT, "_echo"
        ))
        for _ in range(50):
            if (RUNTIME / "ready").is_file() or endpoint.poll() is not None:
                break
            time.sleep(0.1)
        require((RUNTIME / "ready").is_file(), "WAN echo did not start")
        if abort:
            print("PASS forced exit with live fixture resources", flush=True)
            os._exit(42)
        for address, expected in (("198.51.100.1", "198.51.100.100"),
                                  ("2001:db8:52:2::2", "2001:db8:52:1::2")):
            for protocol in ("tcp", "udp"):
                require(run_lan_probe(address, protocol) == expected, address + " " + protocol)
        print("PASS IPv4 TCP/UDP with observed NAT and routed IPv6 TCP/UDP", flush=True)
        run("nft", "-f", "-", rules="""
            insert rule inet b5_netlab_filter forward iifname "lab-lan" oifname "lab-wan" drop
        """)
        require(run_lan_probe("198.51.100.1", "tcp") == "timeout", "expected TCP timeout")
        print("FAULT", flush=True)
        require(sys.stdin.readline() == "continue\n", "management failed during fault")
        handles = run("nft", "-a", "list", "chain", "inet", "b5_netlab_filter", "forward")
        drops = [line.split()[-1] for line in handles.splitlines() if "drop # handle" in line]
        require(len(drops) == 1 and drops[0].isdigit(), "fault rule ownership")
        run("nft", "delete", "rule", "inet", "b5_netlab_filter", "forward", "handle", drops[0])
        require(run_lan_probe("198.51.100.1", "tcp") == "198.51.100.100", "rollback traffic")
        print("PASS controlled timeout and rollback", flush=True)
    for side in SIDES:
        require(not run("ip", "netns", "pids", side).strip(), side + " still has processes")
        run("ip", "netns", "delete", side)
    run("nft", "delete", "table", "inet", "b5_netlab_filter")
    run("nft", "delete", "table", "ip", "b5_netlab_nat")
    require(not run("ip", "netns", "list").strip(), "named namespace leaked")
    require(not run("nft", "list", "tables").strip(), "nftables table leaked")


def health(ca):
    if ca:
        context = ssl.create_default_context(cafile=ca)
        with urllib.request.urlopen("https://127.0.0.1:8081/healthz", context=context, timeout=5) as reply:
            require(reply.status == 200 and json.load(reply)["status"] == "ok", "management health")
        print("PASS trusted management HTTPS", flush=True)


def snapshot():
    route_keys = ("type", "dst", "gateway", "dev", "table", "protocol", "metric")
    routes = [
        [tuple(route.get(key) for key in route_keys)
         for route in json.loads(run("ip", family, "-j", "route", "show", "table", "all"))]
        for family in ("-4", "-6")
    ]
    return (run("ip", "netns", "list"), run("nft", "list", "tables"),
            sorted(link["ifname"] for link in json.loads(run("ip", "-j", "link"))),
            routes, run("sysctl", "-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"))


def no_namespace_users(owned):
    for proc in Path("/proc").iterdir():
        if proc.name.isdecimal():
            for kind in ("net", "mnt", "pid"):
                try:
                    namespace = os.readlink(proc / "ns" / kind)
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    continue
                require(namespace not in owned, f"fixture namespace still used by PID {proc.name}")


def verify(ca):
    require(os.geteuid() == 0, "root required for private Linux namespaces")
    host = [os.readlink("/proc/self/ns/" + kind) for kind in ("net", "mnt", "pid")]
    before = snapshot()
    health(ca)
    for mode in ("normal", "abort", "normal"):
        command = ["timeout", "--kill-after=3s", "90s", "unshare", "--net", "--mount",
                   "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                   sys.executable, SCRIPT, "_child", mode, *host]
        owned = []
        with subprocess.Popen(command, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            for line in child.stdout:
                line = line.rstrip()
                if line.startswith("OWNED "):
                    owned = json.loads(line.removeprefix("OWNED "))
                elif line == "FAULT":
                    health(ca)
                    child.stdin.write("continue\n")
                    child.stdin.flush()
                else:
                    print(line, flush=True)
            result = child.wait(timeout=5)
        require(result == (42 if mode == "abort" else 0), f"{mode} fixture exit {result}")
        require(len(set(owned)) == 5, "namespace identities were not captured")
        no_namespace_users(owned)
        require(snapshot() == before, "outer networking state changed")
        print(f"PASS {mode}: namespace, process and nftables cleanup", flush=True)
        health(ca)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_child":
        topology(sys.argv[3:], sys.argv[2] == "abort")
    elif len(sys.argv) > 1 and sys.argv[1] == "_echo":
        echo()
    elif len(sys.argv) > 1 and sys.argv[1] == "_probe":
        probe(*sys.argv[2:])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--management-ca", help="Trusted CA for the guest's loopback HTTPS API")
        verify(parser.parse_args().management_ca)


if __name__ == "__main__":
    main()
