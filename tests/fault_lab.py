"""Fail-stop and recovery probes restricted to the project's disposable KVM."""
import argparse
import json
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess as sp
import time

from regression_lab import authenticated, guard
from soak_lab import HISTORY, STATE, command, health

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
LAN = ("ip", "netns", "exec", "stage67-lan")
WAN = ("ip", "netns", "exec", "stage67-wan")


def ready(test, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if test():
                return
        except (OSError, sp.SubprocessError):
            pass
        time.sleep(.25)
    raise RuntimeError("recovery timeout")


def rto(label, start, limit):
    delay = time.monotonic() - start
    print(label, "RTO seconds", round(delay, 3), flush=True)
    assert delay <= limit


def edge():
    return command("nft", "-s", "list", "table", "inet", "debian_router_edge")


def smoke():
    health()
    assert command(*LAN, "dig", "+short", "+tries=1", "+time=1",
                   "@192.0.2.1", "router.home.arpa") == "192.0.2.1"
    command("setpriv", "--regid=debian-router-agent", "--clear-groups", AGENT, "request", "status")
    sp.run(["/var/lib/stage67-private/check-data-plane.sh"], check=True, timeout=25)


def read(path, query, params=()):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(query, params).fetchone()[0]


def integrity():
    for path in [STATE / "router.db", *(h[0] for h in HISTORY.values())]:
        assert read(path, "PRAGMA integrity_check") == "ok"


def services():
    before = edge()
    smoke()
    marker = {key: read(path, f"SELECT max({col}) FROM {table}")
              for key, (path, table, col) in HISTORY.items()}
    for name in ("api", "agent", "monitor", "metrics", "sing-box", "lan-dnsmasq"):
        unit = "debian-router-" + name
        if name == "lan-dnsmasq":
            assert command("systemctl", "show", "-P", "Restart", unit) == "on-failure"
        def pid():
            return int(command("systemctl", "show", "-P", "MainPID", unit))
        previous = pid()
        assert previous > 0
        start = time.monotonic()
        command("systemctl", "kill", "--kill-whom=main", "-s", "SIGKILL", unit)
        ready(lambda: pid() not in (0, previous) and command("systemctl", "is-active", unit) == "active", 50)
        ready(lambda: health() is None, 10)
        smoke()
        assert edge() == before
        rto(name, start, 60)
    for key, (path, table, col) in HISTORY.items():
        prev = marker[key]
        ready(lambda: read(path, f"SELECT max({col}) FROM {table}") > prev, 110)
        assert read(path, f"SELECT count(*) FROM {table} WHERE {col}=?", (prev,))
        gap = read(path, f"SELECT max(delta) FROM (SELECT {col}-lag({col}) OVER "
                   f"(ORDER BY {col}) AS delta FROM {table} WHERE {col}>=?)", (prev,))
        print(key, "maximum gap ms", gap)
        assert gap <= 120000
    integrity()


def exhausted():
    # A broken configuration must not create an unbounded restart loop.
    unit = "debian-router-lan-dnsmasq"
    before = edge()
    smoke()
    assert command("systemctl", "show", "-P", "StartLimitBurst", unit) == "4"
    assert command("systemctl", "show", "-P", "StartLimitIntervalUSec", unit) == "1min"
    try:
        for attempt in range(5):
            old = command("systemctl", "show", "-P", "MainPID", unit)
            assert int(old) > 1
            command("systemctl", "kill", "--kill-whom=main", "-s", "SIGKILL", unit)
            time.sleep(3)
            new = command("systemctl", "show", "-P", "MainPID", unit)
            if new == "0":
                time.sleep(3)
                assert command("systemctl", "show", "-P", "MainPID", unit) == "0"
                print("degraded after", attempt + 1, "consecutive failures")
                break
            assert old != new
        else:
            raise RuntimeError("unbounded restarts")
        assert edge() == before
        health()
        dns = sp.run([*LAN, "dig", "+short", "+tries=1", "+time=1",
                      "@192.0.2.1", "router.home.arpa"], capture_output=True, timeout=4)
        assert dns.returncode != 0
    finally:
        start = time.monotonic()
        sp.run(["systemctl", "restart", "debian-router-agent"], check=True, timeout=50)
    # The API also restarts through Requires= and can finish binding later.
    ready(lambda: health() is None, 10)
    smoke()
    assert edge() == before
    rto("operator restart after exhaustion", start, 60)


def wan():
    before = edge()
    smoke()
    # Drop replies at the isolated upstream only. The management NIC is separate.
    tc = (*WAN, "tc", "qdisc")
    assert "fq_codel 0:" in command(*tc, "show", "dev", "peer")
    command(*tc, "add", "dev", "peer", "root", "handle", "145:", "netem", "loss", "100%")
    try:
        for host in ("100.76.10.1", "2001:db8:64:2::2"):
            status = sp.run([*LAN, "ping", "-n", "-c1", "-W2", host], capture_output=True, timeout=5)
            assert status.returncode == 1
        assert "dropped 0," not in command(*WAN, "tc", "-s", "qdisc", "show", "dev", "peer")
        assert edge() == before
        health()
    finally:
        start = time.monotonic()
        command(*tc, "del", "dev", "peer", "root", "handle", "145:")
    smoke()
    assert edge() == before
    rto("WAN", start, 60)


def pending():
    request = authenticated()
    endpoint = "/api/network/lan"
    original = request(endpoint)["config"]
    assert original["pool_end"] == "192.0.2.100"
    before = edge()
    preview = request(endpoint + "/preview", 200, "POST", dict(original, pool_end="192.0.2.102"))
    request(endpoint, 202, "POST", dict(preview["candidate"], revision=preview["revision"]))
    tx = Path("/var/lib/debian-router-agent/network-transaction.json")
    assert b"192.0.2.102" in Path("/var/lib/debian-router-agent/lan-dnsmasq.conf").read_bytes()
    assert json.loads(tx.read_bytes())["stage"] not in ("confirmed", "rolled-back")
    start = time.monotonic()
    sp.run(["systemctl", "restart", "debian-router-agent"], check=True, timeout=60)
    ready(lambda: request(endpoint)["config"] == original, 210)
    smoke()
    assert edge() == before
    integrity()
    assert json.loads(tx.read_bytes())["stage"] == "rolled-back"
    rto("unconfirmed LAN change", start, 300)


if __name__ == "__main__":
    cases = {"services": services, "wan": wan, "pending": pending, "exhausted": exhausted}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=cases)
    guard()
    cases[parser.parse_args().case]()
