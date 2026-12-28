#!/usr/bin/env python3
"""Exercise the local coordinator only in the disposable network-lab KVM."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

from portable_http_vm import CURRENT, DRAFT, STATE, session
from reservation_preview_vm import evidence, old_or_populated

API = CURRENT / "router-api"
STORE = Path("/var/lib/debian-router-coordinator")
ACTIVE = STORE.with_suffix(".pending")
ROOT = Path("/var/lib/debian-router-agent")
DOCUMENT = b'{"version":1,"wan":{"mode":"dhcp"}}'


def run(*args):
    return subprocess.run([API, "config-rehearsal", *args], capture_output=True, timeout=20)


def command(*args):
    for _ in range(12):
        result = run(*args)
        if not result.returncode:
            return json.loads(result.stdout)
        if b"configuration busy" not in result.stderr:
            raise RuntimeError("local coordinator failed", args[0])
        time.sleep(0.1)
    raise RuntimeError("coordinator still busy", args[0])


def metadata(path):
    st = path.lstat()
    return st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, path.read_bytes()


def storage():
    result = {}
    for folder in [STORE, STORE / "scratch"]:
        if folder.is_dir():
            for path in folder.iterdir():
                if path.is_file():
                    result[path] = metadata(path)
    if ACTIVE.exists():
        result[ACTIVE] = metadata(ACTIVE)
    return result


def blocked(request, tag):
    for verb, path in [("PUT", DRAFT), ("POST", "/api/backup"), ("POST", "/api/backup/restore")]:
        _, raw = request(verb, path, DOCUMENT, headers={"If-Match": tag}, expected=(409,))
        assert json.loads(raw)["error"] == "configuration_recovery_pending"


def verify(directory, request):
    assert not ACTIVE.exists() and not ACTIVE.is_symlink()
    baseline = evidence(request)
    assert not json.loads(baseline[-1])["entries"]
    tag = baseline[2]
    storage_before = storage()
    start = command("inspect")
    assert start["stage"] == "idle" and start["owners"] == ["devices", "wan", "lan"]
    assert start == command("inspect") and storage_before == storage()
    for path in [STATE, ROOT / "wan.lock", ROOT / "proxy-routing/.lock", Path("/run/lock/debian-router-install.lock")]:
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert run("inspect").returncode
        finally:
            os.close(fd)
    ids = [start["id_prefix"] + secrets.token_hex(8) for _ in range(2)]
    rev = start["revision"]
    assert run("prepare", ids[0], "0" * 64).returncode
    assert storage_before == storage() and baseline == evidence(request)
    print("PASS read-only inspection, four lock conflicts and stale revision")
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda key: run("prepare", key, rev), ids))
    winner, = [i for i, result in enumerate(results) if result.returncode == 0]
    key = ids[winner]
    prepared = json.loads(results[winner].stdout)
    assert prepared["stage"] == "prepared" and prepared["id"] == key
    try:
        assert run("cancel", ids[1-winner]).returncode
        files = storage()
        assert all(m[1] & 0o777 == 0o600 and m[2:4] == (0, 0) for m in files.values())
        assert {p.name for p in (STORE / "scratch").iterdir()} == set(start["owners"])
        assert command("prepare", key, rev) == prepared == command("status", key)
        assert command("inspect") == prepared and storage() == files
        blocked(request, tag)
        other = session(directory)
        other("DELETE", "/api/auth/session", expected=(204,))
        # Emulate damage to this test's own journal. No other active ID is accepted.
        original = ACTIVE.read_bytes()
        assert json.loads(original)["Body"]["ID"] == key
        try:
            ACTIVE.write_bytes(b'{"Version":-1}')
            assert run("cancel", key).returncode and run("inspect").returncode
            blocked(request, tag)
        finally:
            ACTIVE.write_bytes(original)
        assert command("status", key) == prepared
        assert baseline == evidence(request)
        print("PASS single owner, replay, login/logout, corrupt journal and old panel refused")
    finally:
        closed = command("cancel", key)
    assert closed["stage"] == "cancelled" and command("prepare", key, rev) == closed
    assert command("cancel", key) == closed and command("status", key) == closed
    assert not ACTIVE.exists() and not (STORE / "scratch").exists()
    assert baseline == evidence(request)
    current = command("inspect")
    # The temporary mount exists only in this subprocess. Never fill the guest disk.
    child = subprocess.run([
        "unshare", "--mount", "--propagation", "private", "sh", "-ec",
        'mount -t tmpfs -o size=1M,mode=0700 tmpfs "$1"; umask 077; cat >"$1/decisions"; shift; exec "$@"', "--",
        STORE, API, "config-rehearsal", "prepare",
        current["id_prefix"] + secrets.token_hex(8), current["revision"]
    ], input=(STORE / "decisions").read_bytes(), capture_output=True, timeout=20)
    assert child.returncode and b"insufficient preparation space" in child.stderr
    assert command("inspect") == current and baseline == evidence(request)
    request("PUT", DRAFT + "?dry_run=1", DOCUMENT, headers={"If-Match": tag})
    assert baseline == evidence(request)
    old_or_populated(request, False)
    assert evidence(request)[2:] == baseline[2:]
    print("PASS low space, unchanged revision, actual single save and removal after cancellation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--state-dir", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or os.uname().nodename != "b5-step96":
        raise RuntimeError("use the disposable lab with assertions enabled")
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    request = session(args.state_dir)
    try:
        verify(args.state_dir, request)
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))
    request("GET", DRAFT, expected=(401,))
    print("PASS session closed")


if __name__ == "__main__":
    main()
