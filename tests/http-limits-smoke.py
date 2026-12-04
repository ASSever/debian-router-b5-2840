#!/usr/bin/env python3
"""Verify HTTP limits against the installed package in a disposable KVM guest."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import threading
import time


ORIGIN = "https://127.0.0.1:8081"
STATE = Path("/var/lib/debian-router-b5-2840")
DB = STATE / "router.db"
LIMIT_ERROR = {"error": "too_many_attempts"}


def new_connection():
    return http.client.HTTPSConnection(
        "127.0.0.1", 8081, timeout=30,
        context=ssl.create_default_context(cafile=str(STATE / "tls" / "server.crt")),
    )


def request(method, path, body=None, cookie=None):
    headers = {"Origin": ORIGIN}
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    with closing(new_connection()) as client:
        client.request(method, path, body, headers)
        reply = client.getresponse()
        return reply.status, reply.headers, reply.read()


def login(password):
    return request("POST", "/api/auth/login", {"password": password})


def read_session(password):
    status, headers, _ = login(password)
    assert status == 200, f"fixture login failed with HTTP {status}"
    return headers["Set-Cookie"].split(";", 1)[0]


def check_load(password, baseline):
    start = threading.Barrier(13)

    def reject_password():
        start.wait(timeout=10)
        return login("synthetic wrong password")

    health_times = []
    with ThreadPoolExecutor(max_workers=12) as clients:
        attempts = [clients.submit(reject_password) for _ in range(12)]
        start.wait(timeout=10)
        for _ in range(8):
            began = time.monotonic()
            status, _, reply = request("GET", "/healthz")
            health_times.append(time.monotonic() - began)
            assert status == 200 and json.loads(reply)["status"] == "ok"
        responses = [attempt.result(timeout=30) for attempt in attempts]

    counts = {code: sum(status == code for status, _, _ in responses) for code in (401, 429)}
    assert sum(counts.values()) == 12, f"unexpected login statuses: {counts}"
    if baseline:
        assert counts[401] == 12
    else:
        assert counts[401] and counts[429], f"limited and admitted requests required: {counts}"
        for status, headers, body in responses:
            if status == 429:
                assert headers["Retry-After"] == "10" and "Set-Cookie" not in headers
                assert json.loads(body) == LIMIT_ERROR
        time.sleep(6)
    assert request("GET", "/api/dashboard", cookie=read_session(password))[0] == 200
    print(f"PASS bounded loopback load {counts}, health 8/8, max {max(health_times)*1000:.1f} ms, recovery 200")


def check_slow_request():
    with closing(new_connection()) as client:
        client.putrequest("POST", "/api/auth/login")
        client.putheader("Origin", ORIGIN)
        client.putheader("Content-Type", "application/json")
        client.putheader("Content-Length", "100")
        client.endheaders(b"{")
        started = time.monotonic()
        status = client.getresponse().status
        elapsed = time.monotonic() - started
    assert status == 400 and 12 <= elapsed < 22, (status, elapsed)
    print(f"PASS incomplete request ended after {elapsed:.2f} s with HTTP {status}")

    with closing(new_connection()) as client:
        client.putrequest("POST", "/api/backup/restore")
        client.putheader("Content-Length", str((32 << 20) + 1))
        client.endheaders()
        assert client.getresponse().status == 413
    print("PASS oversized request returned HTTP 413")


def check_backup(password, baseline):
    # Only the disposable guest stores this synthetic payload and setting.
    with sqlite3.connect(DB) as db:
        db.execute("DELETE FROM settings WHERE key GLOB 'step54.payload.*'")
        db.executemany("INSERT INTO settings VALUES (?, ?)", (
            (f"step54.payload.{i}", base64.b64encode(os.urandom(12288)).decode())
            for i in range(768)
        ))
        db.execute("INSERT OR REPLACE INTO settings VALUES ('step54.fixture', 'archived')")
    cookie = read_session(password)
    status, headers, archive = request("POST", "/api/backup", cookie=cookie)
    assert status == 200 and headers["Content-Type"] == "application/zip", f"backup status {status}"
    assert (8 << 20) <= len(archive) < (32 << 20), f"unexpected archive size {len(archive)}"
    with sqlite3.connect(DB) as db:
        db.execute("UPDATE settings SET value='changed' WHERE key='step54.fixture'")
    with closing(new_connection()) as client:
        client.putrequest("POST", "/api/backup/restore")
        client.putheader("Origin", ORIGIN)
        client.putheader("Cookie", cookie)
        client.putheader("Content-Type", "application/zip")
        client.putheader("Content-Length", str(len(archive)))
        client.endheaders(archive[:1024])
        started = time.monotonic()
        if not baseline:
            time.sleep(16)
        client.send(archive[1024:])
        response = client.getresponse()
        elapsed = time.monotonic() - started
        assert response.status == 200, f"restore status {response.status}"
        response.read()
    with sqlite3.connect(DB) as db:
        assert db.execute("SELECT value FROM settings WHERE key='step54.fixture'").fetchone() == ("archived",)
        assert db.execute("SELECT count(*) FROM settings WHERE key GLOB 'step54.payload.*'").fetchone() == (768,)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert request("GET", "/api/dashboard", cookie=cookie)[0] == 401
    print(f"PASS download and restore of {len(archive)} bytes, upload {elapsed:.2f} s, SQLite and session revocation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    vm = subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip()
    if os.geteuid() != 0 or vm not in ("kvm", "qemu"):
        parser.error("run as root inside a disposable KVM/QEMU guest")
    password = (args.state_dir / "fixture-admin").read_text()
    check_backup(password, args.baseline)
    check_load(password, args.baseline)
    if not args.baseline:
        check_slow_request()


if __name__ == "__main__":
    main()
