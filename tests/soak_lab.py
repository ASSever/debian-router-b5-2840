"""One foreground soak per new evidence directory, no background scheduler."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess as sp
import sys
import time

STATE = Path("/var/lib/debian-router-b5-2840")
VERSION = Path("/opt/debian-router-b5-2840/current/VERSION")
HISTORY = {
    "monitor": (Path("/var/lib/debian-router-monitor/monitor.db"), "checks", "checked_at_ms"),
    "metrics": (STATE / "metrics.db", "samples", "sampled_at_ms"),
}
UNITS = ["ssh"] + ["debian-router-" + name for name in
                  ("api", "agent", "metrics", "monitor", "sing-box", "lan-dnsmasq")]
DAY = 86400
INTERVAL = 60


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def command(*args):
    return sp.check_output(args, timeout=6, text=True, stderr=sp.DEVNULL).strip()


def configure(side):
    command("ip", "link", "set", side, "up")
    host = 1 if side == "soaktx" else 2
    command("ip", "addr", "add", f"192.0.2.{host}/30", "dev", side)
    command("ip", "-6", "addr", "add", f"2001:db8:145::{host}/64", "nodad", "dev", side)


def transfer():
    # The first network operation is unshare. Neither endpoint exists on the host.
    os.unshare(os.CLONE_NEWNET)
    command("ip", "link", "add", "soaktx", "type", "veth", "peer", "name", "soakrx")
    parent, child = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        parent.close()
        os.unshare(os.CLONE_NEWNET)
        child.sendall(b"1")
        check(child.recv(1) == b"2", "link not moved")
        configure("soakrx")
        for family, address in [(socket.AF_INET, "192.0.2.2"), (socket.AF_INET6, "2001:db8:145::2")]:
            with socket.socket(family) as server:
                server.bind((address, 18145))
                server.listen(1)
                server.settimeout(4)
                child.sendall(b"3")
                with server.accept()[0] as conn:
                    conn.settimeout(3)
                    with conn.makefile("rb") as stream:
                        check(stream.read(256000) == bytes(256000), "wrong payload")
                    conn.sendall(b"4")
        os._exit(0)
    child.close()
    try:
        parent.settimeout(4)
        check(parent.recv(1) == b"1", "no peer")
        command("ip", "link", "set", "soakrx", "netns", str(pid))
        configure("soaktx")
        parent.sendall(b"2")
        for address in ("192.0.2.2", "2001:db8:145::2"):
            check(parent.recv(1) == b"3", "no listener")
            with socket.create_connection((address, 18145), timeout=3) as client:
                for _ in range(64):
                    client.sendall(bytes(4000))
                    time.sleep(.01)
                check(client.recv(1) == b"4", "missing acknowledgement")
        check(os.waitpid(pid, 0)[1] == 0, "peer failed")
    finally:
        parent.close()


def history():
    values = {}
    for key, (path, table, column) in HISTORY.items():
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            last = db.execute(f"SELECT max({column}) FROM {table}").fetchone()[0]
        check(last and -5 <= time.time() - last / 1000 <= 120, key + " history stale")
        values[key] = [last, path.stat().st_size]
    return values


def health():
    ctx = ssl.create_default_context(cafile=str(STATE / "tls/server.crt"))
    with closing(http.client.HTTPSConnection("127.0.0.1", 8081, context=ctx, timeout=5)) as api:
        api.request("GET", "/healthz")
        res = api.getresponse()
        check(res.status == 200 and json.loads(res.read(4096))["status"] == "ok", "health")


def resources():
    values = {}
    for block in command("systemctl", "show", "-p", "Id,ActiveState,MainPID,NRestarts", *UNITS).split("\n\n"):
        unit = dict(line.split("=", 1) for line in block.splitlines())
        check(unit["ActiveState"] == "active" and int(unit["MainPID"]) > 0, unit["Id"])
        proc = Path("/proc") / unit["MainPID"]
        mem = int((proc / "statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        values[unit["Id"]] = [mem, len(list((proc / "fd").iterdir())), int(unit["NRestarts"])]
    check(len(values) == len(UNITS), "missing unit")
    return values


def measure(version, trial):
    check(VERSION.read_text().strip() == version, "version changed")
    available = int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0])
    free = min(shutil.disk_usage(path).free for path in (STATE, Path.cwd()))
    temps = [int((zone / "temp").read_text()) / 1000
             for zone in Path("/sys/class/thermal").glob("thermal_zone*")
             if (zone / "type").read_text().strip() == "x86_pkg_temp"]
    check((temps or trial) and max(temps, default=0) < 80, "temperature")
    check(available >= 512 * 1024 and free >= 2**30, "resource floor")
    if not trial:
        for device in ("enp2s0", "wlp3s0"):
            check((Path("/sys/class/net") / device / "carrier").read_text().strip() == "1", "management link")
    health()
    services = resources()
    records = history()
    sp.run([sys.executable, "-B", __file__, "--transfer"], check=True, timeout=14)
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return dict(cpu_ticks=[sum(cpu), cpu[3] + cpu[4]], available_kib=available, free=free, temperature=max(temps, default=None),
                services=services, history=records, bytes_per_family=256000)


def validate(rows):
    check(len(rows) >= 1441 and rows[0]["elapsed"] == 0, "short run")
    check(rows[-1]["elapsed"] >= DAY, "under 24 hours")
    for n, row in enumerate(rows):
        check(row["sequence"] == n and not row["trial"], "trial or missing sample")
        check(row["version"] == rows[0]["version"] and row["bytes_per_family"] == 256000, "sample")
        if n:
            check(0 < row["elapsed"] - rows[n - 1]["elapsed"] <= 90, "gap")
            previous = rows[n - 1]
            seconds = (datetime.fromisoformat(row["utc"]) - datetime.fromisoformat(previous["utc"])).total_seconds()
            check(abs(seconds - row["elapsed"] + previous["elapsed"]) < 5, "clock step")
            for key in HISTORY:
                delta = row["history"][key][0] - rows[n - 1]["history"][key][0]
                check(0 <= delta <= 120000, "history gap")


def collect(trial):
    version = VERSION.read_text().strip()
    if trial:
        check(command("systemd-detect-virt", "--vm") == "kvm", "VM required")
    with Path("samples.jsonl").open("x", encoding="utf-8") as output:
        start = time.monotonic()
        boot = time.clock_gettime(time.CLOCK_BOOTTIME)
        for n in range(2 if trial else 1442):
            elapsed = time.monotonic() - start if n else 0
            check(abs(time.clock_gettime(time.CLOCK_BOOTTIME) - boot - elapsed) < 2, "suspend")
            check(elapsed - n * INTERVAL <= 20, "overrun")
            stamp = datetime.now(timezone.utc).isoformat()
            row = measure(version, trial)
            row.update(sequence=n, utc=stamp, elapsed=elapsed, trial=trial, version=version)
            output.write(json.dumps(row, separators=(",", ":")) + "\n")
            output.flush()
            os.fsync(output.fileno())
            if elapsed >= DAY or (trial and n == 1):
                break
            time.sleep(max(0, start + (n + 1) * INTERVAL - time.monotonic()))
    if not trial:
        report()


def report():
    rows = [json.loads(line) for line in Path("samples.jsonl").read_text().splitlines()]
    validate(rows)
    print("PASS", rows[0]["version"], len(rows), rows[0]["utc"], rows[-1]["utc"], rows[-1]["elapsed"])
    for key in ("available_kib", "free", "temperature"):
        values = [row[key] for row in rows]
        print(key, "first/min/max/last", values[0], min(values), max(values), values[-1])
    loads = []
    for before, after in zip(rows, rows[1:]):
        total, idle = (b - a for a, b in zip(before["cpu_ticks"], after["cpu_ticks"]))
        loads.append(round(100 * (1 - idle / total), 2))
    print("CPU busy mean/max percent", round(sum(loads) / len(loads), 2), max(loads))
    for unit in rows[0]["services"]:
        values = [row["services"][unit] for row in rows]
        print(unit, "first/peak/last", values[0], list(map(max, zip(*values))), values[-1])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["collect", "trial", "report"], nargs="?")
    parser.add_argument("--transfer", action="store_true")
    args = parser.parse_args()
    if args.transfer:
        transfer()
    elif args.mode == "report":
        report()
    elif args.mode:
        os.umask(0o077)
        collect(args.mode == "trial")
    else:
        parser.error("mode required")
