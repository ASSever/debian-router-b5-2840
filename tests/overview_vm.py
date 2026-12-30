#!/usr/bin/env python3
"""Read the installed dashboard and inject failed readers in a disposable KVM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from portable_http_vm import CURRENT, session

PATH = "/api/dashboard/overview"
COLLECTOR = "debian-router-metrics.service"
MONITOR = "debian-router-monitor.service"


def system(*args):
    return sp.check_output(["systemctl", *args], text=True, timeout=30).strip()


def before():
    result = {}
    for folder in (Path("/etc/debian-router-b5-2840"), Path("/var/lib/debian-router-agent"),
                   Path("/etc/systemd/network")):
        for path in folder.glob("*"):
            if path.suffix in (".json", ".network", ".nft", ".conf") and path.is_file():
                st = path.lstat()
                result[path] = (st.st_mode, st.st_mtime_ns, hashlib.sha256(path.read_bytes()).digest())
    assert result
    return result


def main():
    if not __debug__ or os.geteuid() or os.uname().nodename != "b5-step96":
        raise RuntimeError("dedicated disposable KVM required")
    req = session(Path("/var/lib/stage67-private"))

    def read():
        start = time.monotonic()
        headers, body = req("GET", PATH)
        seconds = time.monotonic() - start
        assert headers["Cache-Control"] == "no-store"
        data = json.loads(body)
        assert data["version"] == (CURRENT / "VERSION").read_text().strip()
        assert "history" not in data and "config" not in data and len(data["points"]) <= 1
        assert data["sources"]["roles"]["fresh"]
        for role, name in (("wan", "enp1s0"), ("lan", "enp2s0")):
            port = data["ports"][role]
            assert port["device"] == name and port["carrier"] is True
            assert port["speed_mbps"] is None or port["speed_mbps"] > 0
        print("PASS snapshot bytes, seconds, metrics, DNS, WAN", len(body), round(seconds, 3),
              *(data["sources"][name]["state"] for name in ("metrics", "dns", "wan")), flush=True)
        return data, seconds

    try:
        initial = before()
        for unit in (COLLECTOR, MONITOR):
            assert system("is-active", unit) == "active"
        timers = system("list-unit-files", "--type=timer", "--no-legend")
        req("GET", PATH + "?target=unexpected", expected=(400,))
        current, _ = read()
        assert current["points"] and len(current["chart"]) <= 59
        assert "wan" in current and "dhcp_provider" not in current["wan"]
        assert initial == before()
        # The monitor already has its own probe schedule. Pause only the
        # disposable worker. A stalled status read must not delay the WAN.
        try:
            system("stop", COLLECTOR)
            try:
                system("kill", "-s", "STOP", "--kill-whom=main", MONITOR)
                partial, elapsed = read()
                assert partial["sources"]["metrics"]["state"] == "unavailable"
                assert not partial["points"] and "wan" in partial
                assert partial["sources"]["dns"]["state"] == "unavailable"
                assert elapsed < 1.65, "1.2 s source budget plus local TLS and scheduler allowance"
            finally:
                system("kill", "-s", "CONT", "--kill-whom=main", MONITOR)
        finally:
            system("start", COLLECTOR)
        for _ in range(25):
            time.sleep(2)
            result, _ = read()
            if result["points"] and result["sources"]["dns"]["state"] != "unavailable":
                break
        else:
            raise RuntimeError("source did not return")
        assert before() == initial and system("list-unit-files", "--type=timer", "--no-legend") == timers
        assert len(json.loads(req("GET", "/api/dashboard")[1])["points"]) > 0
        print("PASS no configuration changes or new timers, independent sources and legacy history")
    finally:
        req("DELETE", "/api/auth/session", expected=(204,))
    req("GET", PATH, expected=(401,))
    print("PASS unauthenticated request denied")


if __name__ == "__main__":
    main()
