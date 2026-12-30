"""Lifecycle checks invoked only from the isolated IGD lease fixture."""
from datetime import datetime
import json
import os
import signal
import socket
import time

import igd_lab as lab
from igd_lease_lab import (A, B, CLIENTS, DEVICES, NS, ROOT, owner, refresh,
                           request, require, run, wan)


def control(action="status", **values):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect(str(ROOT / "owner.sock"))
        s.sendall(json.dumps(dict(action=action, **values)).encode())
        s.shutdown(socket.SHUT_WR)
        with s.makefile("rb") as f:
            return json.loads(f.readline(8192))


def wait_state(state, count):
    started = time.monotonic()
    for _ in range(45):
        info = control()
        if info["state"] == state and len(info.get("grants") or []) == count:
            return round(time.monotonic() - started, 3)
        time.sleep(.08)
    raise RuntimeError(f"expected {state}/{count}, got {info['state']}")


def active(peer=A):
    request(peer, 40000, seconds=120)
    data = control()
    require(data["state"] == "ready" and len(data["grants"]) == 1, "readback")
    grant = data["grants"][0]
    issued, now, expires = (datetime.fromisoformat(t) for t in
                            (grant["Issued"], data["now"], grant["Expires"]))
    require(all(t.utcoffset() is not None for t in (issued, now, expires))
            and issued <= now < expires, "lease interval")
    require(grant["Target"] == CLIENTS[peer] and grant["Owner"] == DEVICES[CLIENTS[peer]]
            and grant["ID"], "actual owner")
    wan(40000, peer)
    return grant["ID"]


def reload_fixture():
    original = run("nft", "-s", "list", "table", "ip", "fixture", ns=NS).stdout
    run("nft", "-f", "-", ns=NS, data="flush table ip fixture\n" + original)
    require(run("nft", "-s", "list", "table", "ip", "fixture", ns=NS).stdout == original,
            "static fixture reload")


def lifecycle(agent):
    baseline = lab.rules(NS)
    with owner(agent):
        refresh(CLIENTS[A])
        before = lab.rules(NS)
        for _ in range(3):
            info = control()
            require(info["state"] == "ready" and not info["grants"], "read isolation")
        require(before == lab.rules(NS), "read changed rules")
        first = active()
        require(control("revoke", id=first)["state"] == "ready", "manual revoke")
        wan(40000, "closed")
        second = active()
        require(second != first and control("revoke", id=first)["state"] == "stale", "old receipt")
        wan(40000, A)
        require(control("deny", source=CLIENTS[A])["disabled"][CLIENTS[A]], "device deny")
        wan(40000, "closed")
        request(A, 40000, want=606)
        require(control("allow", source=CLIENTS[A])["state"] == "ready", "restore permission")
        wan(40000, "closed")
        active()
        lease = ROOT / "leases"
        original = lease.read_bytes()
        try:
            lease.write_bytes(original.replace(DEVICES[CLIENTS[A]].encode(), b"02:00:00:00:00:33"))
            elapsed = wait_state("ready", 0)
            wan(40000, "closed")
            request(A, 40000, want=606)
        finally:
            lease.write_bytes(original)
        wan(40000, "closed")
        print("PASS read-only status, manual revoke, stale ID, loss of permission, DHCP withdrawal s", elapsed)
        active(B)
        require(control("freeze")["state"] == "paused", "transaction gate")
        wan(40000, "closed")
        request(B, 40000, want=501)
        reload_fixture()
        request(A, 40000, want=501)
        require(control("resume")["state"] == "ready", "transaction complete")
        wan(40000, "closed")
        wan(41000, "static-ok")
        active()
        run("ip", "addr", "add", "198.51.100.3/24", "dev", "wan0", ns=NS)
        try:
            elapsed = wait_state("paused", 0)
            request(B, 40000, want=501)
            wan(40000, "closed")
            require(control("resume")["state"] == "unavailable", "wrong WAN")
        finally:
            run("ip", "addr", "del", "198.51.100.3/24", "dev", "wan0", ns=NS)
        require(control("resume")["state"] == "ready", "WAN restored")
        wan(40000, "closed")
        print("PASS gated firewall reload, no reissue, WAN change withdrew grant s", elapsed)
        active()
        run("nft", "flush", "map", "ip", "b5_igd", "tcp_ports", ns=NS)
        request(B, 40009, want=501)
        wait_state("paused", 0)
        wan(40000, "closed")
        wan(40009, "closed")
        require(control("resume")["state"] == "ready", "reset after mismatch")
        active(B)
    wan(40000, "closed")
    with owner(agent):
        wait_state("ready", 0)
        wan(40000, "closed")
        active()
        request(A, 40000, delete=True)
        wan(40000, "closed")
    require(baseline == lab.rules(NS), "original rules")
    wan(40002, "static-ok")
    print("PASS lost kernel grant, no false success, owner restart empty, baseline unchanged")


def stalled(agent):
    require(run("systemd-detect-virt", "--vm").stdout.strip() == "kvm"
            and socket.gethostname().split(".")[0] == "b5-step96", "VM required")
    with owner(agent) as p:
        active()
        started = time.monotonic()
        os.kill(p.pid, signal.SIGSTOP)
        try:
            time.sleep(5.3)
            wan(40000, "closed")
            wan(41000, "static-ok")
        finally:
            os.kill(p.pid, signal.SIGCONT)
        wait_state("paused", 0)
        request(A, 40000, want=501)
        wan(40000, "closed")
        print("PASS stalled owner: independent 5 s timeout, no replay, observation s",
              round(time.monotonic() - started, 3))
