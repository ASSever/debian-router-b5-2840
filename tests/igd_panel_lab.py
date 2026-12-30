#!/usr/bin/env python3
"""Exercise the installed panel through a private, explicitly launched IGD lab."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import igd_lab as lab
from igd_lease_lab import (A, B, CLIENTS, NS, POLICY, ROOT, WAN, clients, exchange,
                           private, refresh, request, require, run, wan)

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
SOCK = Path("/run/debian-router-igd/owner.sock")
PORT = 40000


def listeners(active):
    for proto, port in [("t", 49152), ("u", 1900)]:
        rows = run("ss", "-Hln" + proto, "sport", "=", ":" + str(port), ns=NS).stdout
        require(bool(rows.strip()) == active, "unexpected listener state")


def serve():
    private()
    require(not SOCK.exists() and os.path.samefile(SOCK.parent, "/proc/1/root" + str(SOCK.parent)),
            "expected one private control directory")
    with lab.links(dhcp=True), clients():
        baseline = lab.rules(NS)
        with sp.Popen(lab.command(AGENT, "igd-lease", "--panel", ns=NS), stdin=sp.PIPE,
                      stdout=sp.DEVNULL, text=True) as owner:
            try:
                owner.stdin.write(json.dumps(POLICY))
                owner.stdin.close()
                for _ in range(60):
                    if SOCK.is_socket():
                        break
                    require(owner.poll() is None, "owner failed")
                    time.sleep(.1)
                require(SOCK.is_socket() and SOCK.stat().st_mode & 0o777 == 0o600, "socket mode")
                listeners(False)
                wan(PORT, "closed")
                print("PASS isolated panel off by default")
                (ROOT / "ready").write_text(str(owner.pid))
                for _ in range(5600):
                    if (ROOT / "finish").exists() or (ROOT / "stop").exists():
                        break
                    require(owner.poll() is None, "owner exited")
                    time.sleep(.1)
                if (ROOT / "stop").exists():
                    require(socket.gethostname().split(".")[0] == "b5-step96" and
                            run("systemd-detect-virt", "--vm").stdout.strip() == "kvm", "VM required")
                    listeners(True)
                    wan(PORT, A)
                else:
                    require((ROOT / "finish").exists(), "no finish signal")
                    listeners(False)
                    wan(PORT, "closed")
            finally:
                if owner.poll() is None:
                    owner.terminate()
                    owner.wait(timeout=6)
        require(owner.returncode == 0 and not SOCK.exists(), "owner cleanup")
        listeners(False)
        require(lab.rules(NS) == baseline, "static rules changed")
        wan(41000, "static-ok")
        wan(PORT, "closed")
    print("PASS original static rules and control flow, sockets and topology cleaned")


def step(action):
    private()
    require(SOCK.is_socket() and (ROOT / "ready").exists(), "lab not ready")
    wan(41000, "static-ok")
    if action in ("add-a", "add-b", "block-a", "conflict"):
        listeners(True)
        peer = A if action.endswith("-a") else B
        refresh(CLIENTS[peer])
        want = {"block-a": 606, "conflict": 718}.get(action, 0)
        request(peer, PORT, seconds=120, want=want)
        wan(PORT, "closed" if want == 606 else A if want == 718 else peer)
    elif action in ("closed", "off", "finish"):
        listeners(action == "closed")
        wan(PORT, "closed")
        if action == "finish":
            (ROOT / "finish").touch(exist_ok=False)
    elif action == "hold":
        with open("/run/netns/" + WAN, "rb", buffering=0) as ns:
            os.setns(ns.fileno(), os.CLONE_NEWNET)
        with socket.create_connection((lab.WAN, PORT), timeout=1) as conn:
            require(exchange(conn) == A, "initial flow")
            print("PASS established", flush=True)
            for _ in range(160):
                time.sleep(.25)
                try:
                    if exchange(conn) == A:
                        continue
                except (TimeoutError, ConnectionResetError, ConnectionRefusedError):
                    pass
                break
            else:
                raise RuntimeError("existing connection still active")
    else:
        raise ValueError("unrecognised lab action")
    print("PASS verified", action)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("use serve or a single lab action")
    if sys.argv[1] == "serve":
        serve()
    else:
        step(sys.argv[1])
