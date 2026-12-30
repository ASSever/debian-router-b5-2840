#!/usr/bin/env python3
"""Compare live private grants with a real export and backup, without saving either."""
import io
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from portable_http_vm import session


def live(pid):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect(f"/proc/{pid}/root/run/b5-igd/owner.sock")
        s.sendall(b'{"action":"status"}')
        s.shutdown(socket.SHUT_WR)
        with s.makefile("rb") as f:
            data = json.loads(f.readline(8192))
    if data["state"] != "ready" or len(data["grants"] or []) != 2:
        raise RuntimeError("two live grants required", data["state"], len(data.get("grants") or []))
    return {entry["ID"].encode() for entry in data["grants"]}


def main():
    if os.geteuid() or socket.gethostname().split(".")[0] != "b5-step96" or \
            sp.check_output(["systemd-detect-virt", "--vm"]).strip() != b"kvm":
        raise RuntimeError("disposable KVM only")
    pid = int(sys.argv[1])
    if pid < 2 or os.path.samefile(f"/proc/{pid}/ns/net", "/proc/self/ns/net") or \
            os.stat(f"/proc/{pid}/root/run").st_dev == os.stat("/run").st_dev:
        raise RuntimeError("wrong fixture")
    ids = live(pid)
    request = session(Path("/var/lib/stage67-private"))
    try:
        _, pair = request("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
        if set(json.loads(pair)) != {"json", "yaml"}:
            raise RuntimeError("export")
        permit = {"password": Path("/var/lib/stage67-private/fixture-admin").read_text(), "action": "backup"}
        for attempt in range(5):
            request("POST", "/api/auth/archive-permit", json.dumps(permit).encode(), expected=(204,))
            headers, archive = request("POST", "/api/backup", expected=(200, 409))
            if headers["Content-Type"] == "application/zip":
                break
            if json.loads(archive).get("error") != "snapshot_busy":
                raise RuntimeError("unexpected archive refusal")
            print("Retry busy snapshot with a fresh permit")
            time.sleep(.37)
        if headers["Content-Type"] != "application/zip":
            raise RuntimeError("invalid archive")
        with zipfile.ZipFile(io.BytesIO(archive)) as files:
            if "SHA256SUMS" not in files.namelist() or not any(p.startswith("configs/") for p in files.namelist()):
                raise RuntimeError("missing configuration")
            markers = ids | {b"/run/b5-igd/", b"igd_grants", b"igd_leases", b"b5_igd"}
            if any(m in pair for m in markers) or any(
                    any(m in raw for m in markers) for raw in (files.read(p) for p in files.namelist())):
                raise RuntimeError("runtime lease in portable data")
        if ids != live(pid):
            raise RuntimeError("live owner changed during export")
        print("PASS two live leases absent from paired export and all ZIP entries")
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))


if __name__ == "__main__":
    main()
