"""Interrupt a real device-profile restore inside the disposable two-peer VM."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import signal
import sqlite3
import ssl
import time

from fault_lab import integrity, ready, rto, smoke
from regression_lab import guard, PRIVATE
from soak_lab import STATE, command, health

ORIGIN = "https://127.0.0.1:8081"
PROFILE = "02:00:00:00:01:45"
MARKER = STATE / "restore-pending.json"
JOURNAL = Path("/var/lib/debian-router-agent/restore-journal.json")


def post(path, body, session="", extra=None, status=200):
    binary = isinstance(body, bytes)
    headers = {"Origin": ORIGIN, "Content-Type": "application/zip" if binary else "application/json"}
    if session:
        headers["Cookie"] = session
    headers.update(extra or {})
    ctx = ssl.create_default_context(cafile=str(STATE / "tls/server.crt"))
    with closing(http.client.HTTPSConnection("127.0.0.1", 8081, context=ctx, timeout=30)) as api:
        api.request("POST", "/api/" + path, body if binary else json.dumps(body), headers)
        res = api.getresponse()
        assert res.status == status, (path, res.status)
        return res.getheader("Set-Cookie", "").split(";")[0], res.read()


def exercise(db):
    password = (PRIVATE / "fixture-admin").read_text()
    session = post("auth/login", dict(password=password))[0]

    def grant(action):
        permit = post("auth/archive-permit", dict(password=password, action=action), session, status=204)[0]
        return session + "; " + permit

    sql = "SELECT name FROM device_profiles WHERE mac=?"
    assert db.execute(sql, (PROFILE,)).fetchone() is None
    with db:
        db.execute("INSERT INTO device_profiles(zone,mac,name,comment,offline_after_minutes,revision) "
                   "VALUES('lan',?,'archived','',30,1)", (PROFILE,))
    try:
        archive = post("backup", {}, grant("backup"))[1]
        with db:
            db.execute("DELETE FROM device_profiles WHERE mac=?", (PROFILE,))
        plan = json.loads(post("backup/preview", archive, grant("restore"))[1])["plan"]
        headers = {"X-Restore-Plan": plan, "X-Restore-Components": "devices", "X-Restore-Confirm": "apply"}
        pid = int(command("systemctl", "show", "-P", "MainPID", "debian-router-api"))
        assert pid > 1 and Path(f"/proc/{pid}/exe").resolve().name == "router-api"
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(post, "backup/restore", archive, grant("restore"), headers)
            end = time.monotonic() + 12
            while not MARKER.exists() and not result.done() and time.monotonic() < end:
                time.sleep(.001)
            assert MARKER.exists() and not result.done()
            start = time.monotonic()
            os.kill(pid, signal.SIGKILL)
            try:
                result.result(timeout=32)
            except (http.client.RemoteDisconnected, ConnectionError):
                pass
            else:
                raise RuntimeError("restore was not interrupted")
        ready(lambda: not MARKER.exists() and not JOURNAL.exists() and health() is None, 100)
        assert db.execute(sql, (PROFILE,)).fetchone() is None
        integrity()
        smoke()
        post("auth/login", dict(password=password))
        rto("interrupted restore before commit", start, 300)
    finally:
        with db:
            db.execute("DELETE FROM device_profiles WHERE mac=?", (PROFILE,))


if __name__ == "__main__":
    guard()
    assert not MARKER.exists() and not JOURNAL.exists()
    with closing(sqlite3.connect(STATE / "router.db")) as db:
        exercise(db)
