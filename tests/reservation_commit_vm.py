#!/usr/bin/env python3
"""Check one DHCP generation and lost replies in the isolated network lab."""
import argparse
import grp
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import time

from portable_http_vm import CURRENT, session
from reservation_preview_vm import HOSTS, LEASES, LIST, PREVIEW, batch

WRITE = LIST + "/batch"
DNS = "debian-router-lan-dnsmasq"
AGENT = "debian-router-agent"
LOG = Path("/var/lib/debian-router-agent/dhcp-batch.json")


def run(*args):
    return subprocess.check_output(args, timeout=30, text=True).strip()


def identity(path):
    stat = path.stat()
    return stat.st_uid, stat.st_gid, stat.st_mode, path.read_bytes()


def pid(unit):
    result = int(run("systemctl", "show", "-P", "MainPID", unit))
    assert result > 1
    return result


def signals():
    return run("journalctl", "--boot", "--no-pager", "-o", "cat", "-u", DNS).count("Sent signal SIGHUP")


def client():
    for protocol in ("+tcp", "+notcp"):
        value = run("ip", "netns", "exec", "stage67-lan", "dig", "+short", "+tries=1",
                    "+time=2", protocol, "@192.0.2.1", "router.home.arpa", "A")
        assert value == "192.0.2.1"
    run("sh", "wait-data-plane.sh")


def read(request, path):
    return json.loads(request("GET", path)[1])


def prepare(request, rows, **options):
    source = read(request, LIST)
    change = dict(expected_zone=source["zone"], items=rows, **options)
    plan = json.loads(request("POST", PREVIEW, json.dumps(change).encode())[1])
    assert plan["valid"]
    return dict(id=plan["id_prefix"] + secrets.token_hex(16), revision=plan["revision"], batch=change), plan


def commit(request, document, changed=True):
    before = signals()
    inode = HOSTS.stat().st_ino
    raw = json.dumps(document).encode()
    h, response = request("POST", WRITE, raw)
    outcome = json.loads(response)
    assert h["Cache-Control"] == "no-store" and outcome["id"] == document["id"]
    assert outcome["stage"] == "confirmed" and outcome["changed"] == changed
    assert outcome == read(request, WRITE + "?id=" + document["id"])
    assert request("POST", WRITE, raw)[1] == response
    assert outcome["revision"] == prepare(request, [])[0]["revision"]
    assert signals() == before + int(changed)
    assert (HOSTS.stat().st_ino != inode) == changed
    return outcome


def disconnect(document, stop):
    # The peer GID is part of the production socket contract. Drop only the
    # client connection as soon as the complete candidate becomes visible.
    gid = os.getegid()
    agent = pid(AGENT)
    inode = HOSTS.stat().st_ino
    with socket.socket(socket.AF_UNIX) as peer:
        try:
            os.setegid(grp.getgrnam("debian-router-agent").gr_gid)
            peer.connect("/run/debian-router-agent/agent.sock")
        finally:
            os.setegid(gid)
        peer.sendall(json.dumps({"operation": "reservation-commit", "reservation_commit": document}).encode() + b"\n")
        peer.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + 10
        while HOSTS.stat().st_ino == inode:
            assert time.monotonic() < deadline
            time.sleep(.001)
        if stop:
            os.kill(agent, signal.SIGSTOP)
    if stop:
        try:
            assert json.loads(LOG.read_bytes())["Pending"]["ID"] == document["id"]
            run("systemctl", "--no-block", "stop", AGENT)
        finally:
            os.kill(agent, signal.SIGKILL)


def independent_return(request, original):
    document, _ = prepare(request, batch(2))
    start = time.monotonic()
    try:
        disconnect(document, True)
        timer = "router-reservation-revert-" + document["id"] + ".timer"
        assert run("systemctl", "is-active", timer) == "active"
        while json.loads(LOG.read_bytes())["Pending"] is not None:
            assert time.monotonic() - start < 58
            time.sleep(.2)
        assert run("systemctl", "show", "-P", "MainPID", AGENT) == "0"
        assert identity(HOSTS) == original
        client()
        print("PASS independent batch return with agent stopped", round(time.monotonic() - start, 2), flush=True)
    finally:
        run("systemctl", "start", AGENT, "debian-router-api")
        time.sleep(3)
    result = read(request, WRITE + "?id=" + document["id"])
    assert result["stage"] == "rolled-back" and result["revision"] == document["revision"]
    request("POST", WRITE, json.dumps(document).encode(), expected=(409,))
    assert identity(HOSTS) == original


def check(request, interrupt):
    original = identity(HOSTS)
    assert not original[-1] and not read(request, LIST)["entries"]
    leases = identity(LEASES)
    assert b" 192.0.2.100 " in leases[-1]
    dns = pid(DNS)
    client()
    first, _ = prepare(request, batch(2))
    request("POST", WRITE, json.dumps(dict(first, revision="a"*64)).encode(), expected=(409,))
    request("GET", WRITE + "?id=" + first["id"], expected=(404,))
    request("POST", WRITE, json.dumps(first).encode(), headers={"Origin": "https://foreign.invalid"}, expected=(403,))
    assert identity(HOSTS) == original
    commit(request, first)
    request("POST", WRITE, json.dumps(dict(first, revision="b"*64)).encode(), expected=(409,))
    mixed, plan = prepare(request, [dict(batch(1)[0], address="192.0.2.50"), batch(3)[2]],
                          delete=["host-02aa00000001"], destructive=True)
    assert {r["action"] for r in plan["rows"]} == {"add", "change", "delete"}
    commit(request, mixed)
    assert read(request, LIST)["entries"] == plan["final"]
    commit(request, prepare(request, [])[0], False)
    client()
    print("PASS one HUP for mixed add/change/delete, none for retry or empty difference", flush=True)
    lost, plan = prepare(request, batch(4))
    before = signals()
    disconnect(lost, False)
    for _ in range(60):
        outcome = read(request, WRITE + "?id=" + lost["id"])
        if outcome["stage"] != "applying":
            break
        time.sleep(.1)
    assert outcome["stage"] == "confirmed" and outcome["changed"]
    assert read(request, LIST)["entries"] == plan["final"]
    assert signals() == before + 1 and pid(DNS) == dns
    assert json.loads(request("POST", WRITE, json.dumps(lost).encode())[1]) == outcome
    assert signals() == before + 1
    assert identity(LEASES) == leases
    print("PASS response lost after replacement, result by ID, same service and foreign leases", flush=True)
    run("systemctl", "restart", AGENT)
    time.sleep(3)
    assert read(request, WRITE + "?id=" + lost["id"]) == outcome
    assert read(request, LIST)["entries"] == plan["final"]
    commit(request, prepare(request, [], mode="replace", destructive=True)[0])
    assert identity(HOSTS) == original and identity(LEASES) == leases
    if interrupt:
        independent_return(request, original)
    assert not read(request, LIST)["entries"] and identity(LEASES) == leases
    assert not list(HOSTS.parent.glob(".router-dhcp-*"))
    assert not list(LOG.parent.glob(".dnsmasq-check-*"))
    client()
    print("PASS post-decision restart, baseline bytes and rights, DNS TCP/UDP and traffic")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--interrupt-agent", action="store_true", help="kill the lab agent mid-switch")
    args = parser.parse_args()
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    request = session(args.state_dir)
    try:
        check(request, args.interrupt_agent)
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))
    request("GET", WRITE + "?id=" + "a"*48, expected=(401,))
    request("POST", WRITE, b"{}", expected=(401,))
    print("PASS logout and denied access")


if __name__ == "__main__":
    main()
