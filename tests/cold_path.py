"""Reproduce the short TCP test from step 50 inside disposable KVM networks."""

from contextlib import contextmanager
import json
import os
import socket
import subprocess as sp
import sys
import time

BLOCK = bytes(range(256)) * 256
SIZE = 32 * 1024 * 1024
PORT = 18144
CLIENT, ROUTER, SERVER = ("trial144-" + role for role in ("client", "router", "server"))


def run(*cmd):
    return sp.check_output(cmd, timeout=10, text=True).strip()


def require_vm():
    if (os.geteuid() != 0 or run("systemd-detect-virt", "--vm") != "kvm"
            or run("hostname") != "b5-step96" or not __debug__):
        raise SystemExit("requires the isolated project KVM guest")


@contextmanager
def route(version):
    created = []
    try:
        for ns in (CLIENT, ROUTER, SERVER):
            run("ip", "netns", "add", ns)
            created.append(ns)
            run("ip", "-n", ns, "link", "set", "lo", "up")
        run("ip", "netns", "exec", ROUTER, "sysctl", "-qw",
            "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        for i, endpoint in enumerate((CLIENT, SERVER), 1):
            port = "r" + str(i)
            run("ip", "-n", ROUTER, "link", "add", port, "type", "veth",
                "peer", "name", "end0", "netns", endpoint)
            prefix = f"198.18.{i}." if version == 4 else f"2001:db8:{i}::"
            for ns, dev, suffix in ((ROUTER, port, "1"), (endpoint, "end0", "2")):
                run("ip", "-n", ns, "link", "set", dev, "up")
                address = prefix + suffix
                params = [address + "/24"] if version == 4 else [address + "/64", "nodad"]
                run("ip", "-n", ns, "address", "add", *params, "dev", dev)
            run("ip", "-n", endpoint, "route", "add", "default", "via", prefix + "1")
        yield prefix + "2"
    finally:
        for ns in reversed(created):
            run("ip", "netns", "del", ns)


def receive(conn):
    buf = bytearray(len(BLOCK))
    view = memoryview(buf)
    for _ in range(SIZE // len(BLOCK)):
        pos = 0
        while pos < len(buf):
            size = conn.recv_into(view[pos:])
            if not size:
                raise ValueError("truncated stream")
            pos += size
        if buf != BLOCK:
            raise ValueError("corrupt stream")
    if conn.recv(1):
        raise ValueError("extra data")
    conn.sendall(b"OK")


def transmit(host):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family) as conn:
        conn.settimeout(8)
        start = time.monotonic_ns()
        conn.connect((host, PORT))
        connected = time.monotonic_ns()
        for _ in range(SIZE // len(BLOCK)):
            conn.sendall(BLOCK)
        conn.shutdown(socket.SHUT_WR)
        if conn.recv(2, socket.MSG_WAITALL) != b"OK":
            raise ValueError("no acknowledgement")
        end = time.monotonic_ns()
    return dict(connect_ms=round((connected-start)/1e6, 3),
                transfer_ms=round((end-connected)/1e6, 3),
                total_mbps=round(8000*SIZE/(end-start), 2),
                payload_mbps=round(8000*SIZE/(end-connected), 2))


def tentative():
    return sum(len(run("ip", "-n", ns, "-6", "-o", "address", "show",
                       "scope", "link", "tentative").splitlines())
               for ns in (ROUTER, CLIENT, SERVER))


def trial(version, repeat, wait=False):
    with route(version) as host:
        initial = tentative() if version == 6 else 0
        start = time.monotonic()
        if wait:
            while tentative():
                if time.monotonic() - start > 5:
                    raise RuntimeError("link-local DAD did not finish")
                time.sleep(.04)
            # Keep neighbor discovery cold in the ready control as well.
            for ns in (ROUTER, CLIENT, SERVER):
                run("ip", "-n", ns, "-6", "neigh", "flush", "all")
        ready_ms = round((time.monotonic() - start) * 1000, 2)
        # The listener is created only inside the new server namespace.
        with open("/proc/self/ns/net", "rb") as original:
            try:
                with open("/run/netns/" + SERVER, "rb") as server_ns:
                    os.setns(server_ns, os.CLONE_NEWNET)
                listener = socket.create_server((host, PORT), family=socket.AF_INET6
                                                if version == 6 else socket.AF_INET)
            finally:
                os.setns(original, os.CLONE_NEWNET)
        with listener:
            listener.settimeout(10)
            for phase in ("cold", "warm", "warm2"):
                pending = tentative() if version == 6 else 0
                neighbors = sum(len(run("ip", "-n", ns, f"-{version}", "neigh",
                                        "show").splitlines()) for ns in (CLIENT, ROUTER, SERVER))
                cmd = ["ip", "netns", "exec", CLIENT, sys.executable, "-I", __file__, "--send", host]
                with sp.Popen(cmd, stdout=sp.PIPE, text=True) as sender:
                    with listener.accept()[0] as conn:
                        conn.settimeout(8)
                        receive(conn)
                    data, _ = sender.communicate(timeout=10)
                    if sender.returncode:
                        raise ValueError("transfer failed")
                    row = dict(ip=version, run=repeat, phase=phase, wait=wait, initial=initial,
                               tentative=pending, neighbors=neighbors, wait_ms=ready_ms)
                    print(json.dumps({**row, **json.loads(data)}), flush=True)


if __name__ == "__main__":
    require_vm()
    if sys.argv[1:] == ["--isolated"]:
        for index in range(1, 4):
            for family in (4, 6):
                trial(family, index)
            trial(6, index, wait=True)
    elif (len(sys.argv) == 3 and sys.argv[1] == "--send"
          and sys.argv[2] in ("198.18.2.2", "2001:db8:2::2")
          and run("ip", "netns", "identify") == CLIENT):
        print(json.dumps(transmit(sys.argv[2])))
    else:
        raise SystemExit("use --isolated")
