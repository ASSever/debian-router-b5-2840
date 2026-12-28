#!/usr/bin/env python3
"""Run only on synthetic data inside the disposable two-link Debian KVM."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from coordinator_vm import ACTIVE, API
from portable_http_vm import CURRENT, STATE, session
from reservation_preview_vm import evidence

STORE = Path("/var/lib/debian-router-trial")
VALUE = STORE / "value"
SYSTEM = Path("/etc/systemd/system")
PREFIX = [API, "config-rehearsal", "trial"]


def run(*args, **kwargs):
    return subprocess.run(args, timeout=40, capture_output=True, **kwargs)


def require(*args):
    result = run(*args)
    if result.returncode:
        raise RuntimeError("test command failed", args[0])
    return result.stdout.strip()


def trial(*args):
    for _ in range(10):
        p = run(*PREFIX, *args)
        if p.returncode == 0:
            return json.loads(p.stdout)
        if b"configuration busy" not in p.stderr:
            raise RuntimeError("unexpected failure", args[0])
        time.sleep(0.2)
    raise RuntimeError("busy", args[0])


def prepare():
    start = trial("inspect")
    assert start["stage"] == "idle"
    key = start["id_prefix"] + secrets.token_hex(8)
    prepared = trial("prepare", key, start["revision"])
    assert prepared["stage"] == "prepared" and prepared["id"] == key
    assert ACTIVE.is_file() and VALUE.exists() == start["fixture"]
    print("prepared", round(time.monotonic(), 3), flush=True)
    return key


def unit(key):
    return "debian-router-trial-" + key


def arm(key):
    saved = VALUE.exists()
    result = trial("arm", key)
    assert result["stage"] == "waiting" and result["id"] == key
    assert saved != VALUE.exists()
    name = unit(key)
    require("systemd-analyze", "verify", SYSTEM / (name + ".timer"), SYSTEM / (name + ".service"))
    assert require("systemctl", "show", "-P", "SubState", name + ".timer") == b"waiting"
    assert require("systemctl", "show", "-P", "RestrictAddressFamilies", name + ".service") == b"AF_UNIX"
    assert require("systemctl", "show", "-P", "NoNewPrivileges", name + ".service") == b"yes"
    assert (SYSTEM / "multi-user.target.wants" / (name + ".service")).resolve(strict=True) == SYSTEM / (name + ".service")
    assert trial("status", key) == trial("arm", key) == result
    assert run(*PREFIX, "cancel", "0" * 32).returncode
    assert run(API, "config-rehearsal", "cancel", key).returncode
    deadline = result["deadline_us"] / 1e6
    print("armed", round(time.monotonic(), 3), "deadline", round(deadline, 3), flush=True)
    return deadline


def closed(key, decision, exists):
    assert not os.path.lexists(ACTIVE) and not os.path.lexists(STORE / "scratch")
    for action in ["status", "recover", "confirm", "cancel"]:
        result = trial(action, key)
        assert result["stage"] == decision and result["id"] == key
    if exists:
        assert VALUE.read_bytes() == b"synthetic-generation-v1\n" and VALUE.stat().st_mode & 0o777 == 0o600
    else:
        assert not os.path.lexists(VALUE)
    assert trial("inspect")["fixture"] == exists
    for target in [SYSTEM / (unit(key) + ext) for ext in (".service", ".timer")] + [
            SYSTEM / "multi-user.target.wants" / (unit(key) + ".service")]:
        assert not os.path.lexists(target)
    assert require("systemctl", "show", "-P", "ActiveState", unit(key) + ".timer") == b"inactive"
    print("PASS", decision, round(time.monotonic(), 3), "receipt, value and cleanup", flush=True)


def complete(key, deadline, decision, exists):
    while ACTIVE.exists() and time.monotonic() < deadline + 18:
        time.sleep(0.1)
    assert time.monotonic() >= deadline
    closed(key, decision, exists)


def fail_control(key, verb, action):
    # Only this child sees the shim. PID 1 and the worker keep the real
    # systemctl. The shim rejects exactly one operation on this trial.
    assert verb in ("start", "stop")
    with tempfile.TemporaryDirectory(dir="/root", prefix="trial-lab-") as root:
        real = Path(root) / "systemctl"
        require("cp", "/usr/bin/systemctl", real)
        seen = Path(root) / "refused"
        shim = Path(root) / "refuse"
        shim.write_text(f'#!/bin/sh\nif [ "$*" = "{verb} {unit(key)}.timer" ]; then touch {seen}; exit 9; fi\n'
                        f'exec {real} "$@"\n', encoding="ascii")
        shim.chmod(0o700)
        p = run("unshare", "--mount", "--propagation", "private", "sh", "-ec",
                'mount --bind "$1" /usr/bin/systemctl; shift; exec "$@"', "--", shim, *PREFIX, action, key)
        assert p.returncode and seen.exists() and b"recovery required" in p.stderr


def failures():
    key = prepare()
    fail_control(key, "start", "arm")
    assert not VALUE.exists() and trial("status", key)["stage"] == "arming"
    assert trial("cancel", key)["stage"] == "rolled-back"
    closed(key, "rolled-back", False)
    print("PASS timer failed to start, no first write")
    key = prepare()
    arm(key)
    image = STORE / "scratch" / "devices"
    original = image.read_bytes()
    try:
        image.write_bytes(b"damaged")
        for action in ["cancel", "status", "confirm", "recover"]:
            p = run(*PREFIX, action, key)
            assert p.returncode and b"docs/network-rollback.md" in p.stderr
        assert ACTIVE.exists() and VALUE.exists()
        assert run(API, "config-rehearsal", "inspect").returncode
    finally:
        image.write_bytes(original)
    assert trial("cancel", key)["stage"] == "rolled-back"
    closed(key, "rolled-back", False)
    print("PASS corrupt image retained write exclusion, local repair and cancel")
    key = prepare()
    deadline = arm(key)
    fail_control(key, "stop", "confirm")
    assert trial("status", key)["stage"] == "confirmed" and VALUE.exists()
    assert require("systemctl", "show", "-P", "SubState", unit(key) + ".timer") == b"waiting"
    complete(key, deadline, "confirmed", True)
    print("PASS late timer preserved durable confirmation")
    key = prepare()
    arm(key)
    assert trial("confirm", key)["stage"] == "confirmed"
    closed(key, "confirmed", False)
    print("PASS original fixture restored with a second confirmed transition")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=["failures", "start", "offline", "reboot", "check", "partial", "contention"])
    parser.add_argument("--state-dir", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or os.uname().nodename != "b5-step96" or os.geteuid() or require("systemd-detect-virt") != b"kvm":
        raise RuntimeError("disposable KVM only")
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    receipt = args.state_dir / "trial-lab.json"
    assert not args.state_dir.is_symlink() and args.state_dir.stat().st_uid == 0 and not args.state_dir.stat().st_mode & 0o077
    boot = Path("/proc/sys/kernel/random/boot_id").read_text()
    if args.mode == "failures":
        assert not receipt.exists()
        request = session(args.state_dir)
        try:
            before = evidence(request)
            failures()
            assert before == evidence(request)
        finally:
            request("DELETE", "/api/auth/session", expected=(204,))
    elif args.mode == "contention":
        key = prepare()
        deadline = arm(key)
        lock = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            time.sleep(max(0, deadline + 16 - time.monotonic()))
            assert ACTIVE.exists() and VALUE.exists()
            assert int(require("systemctl", "show", "-P", "NRestarts", unit(key) + ".service")) >= 6
        finally:
            os.close(lock)
        complete(key, deadline + 16, "rolled-back", False)
        print("PASS retry after lock held for 16 seconds beyond deadline")
    elif args.mode == "partial":
        assert not receipt.exists() and not os.path.lexists(VALUE)
        key = prepare()
        # The private mount prevents publication after the durable intent.
        # Neither system unit nor the first fixture write may exist.
        p = run("unshare", "--mount", "--propagation", "private", "sh", "-ec",
                'mount --bind "$1" "$1"; mount -o remount,bind,ro "$1"; shift; exec "$@"',
                "--", SYSTEM, *PREFIX, "arm", key)
        assert p.returncode and b"recovery required" in p.stderr
        assert trial("status", key)["stage"] == "arming" and not VALUE.exists()
        # A concurrent reader delays the startup check. It cannot consume
        # the only boot attempt or release the hold on the current boot.
        lock = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_SH)
            with subprocess.Popen([API, "config-rehearsal", "startup"], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as check:
                try:
                    time.sleep(1)
                    assert check.poll() is None
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                data, _ = check.communicate(timeout=10)
                assert check.returncode == 0 and json.loads(data)["stage"] == "arming"
        finally:
            os.close(lock)
        assert not list(SYSTEM.glob(unit(key) + ".*"))
        assert not (SYSTEM / "multi-user.target.wants" / (unit(key) + ".service")).is_symlink()
        with receipt.open("x") as out:
            json.dump([key, 0, boot], out)
            out.flush()
            os.fsync(out)
        print("PASS interrupted before publishing units, ready to reboot guest")
    elif args.mode == "start":
        assert not receipt.exists() and not os.path.lexists(VALUE)
        key = prepare()
        deadline = arm(key)
        with receipt.open("x") as out:
            json.dump([key, deadline, boot], out)
            out.flush()
            os.fsync(out)
    else:
        key, deadline, previous = json.loads(receipt.read_bytes())
        if args.mode == "reboot":
            assert previous == boot and VALUE.exists() and deadline > time.monotonic() + 3
            assert trial("status", key)["stage"] == "waiting"
            print("PASS ready to restart guest before deadline")
            return
        if args.mode == "offline":
            assert previous == boot and VALUE.exists() and deadline > time.monotonic() + 2
            require("systemctl", "stop", "debian-router-api", "debian-router-agent")
            complete(key, deadline, "rolled-back", False)
            for service in ["debian-router-api", "debian-router-agent"]:
                assert require("systemctl", "show", "-P", "ActiveState", service) == b"inactive"
            require("systemctl", "start", "debian-router-agent", "debian-router-api")
            print("PASS independent expiry with both applications stopped")
        else:
            assert previous != boot
            closed(key, "rolled-back", False)
            worker = unit(key) + ".service" if deadline else "debian-router-agent.service"
            events = require("journalctl", "-b", "-u", worker, "-o", "cat", "--no-pager")
            assert b'"stage":"rolled-back"' in events and key.encode() in events
            print("PASS recovery from another boot without login")
        receipt.unlink()


if __name__ == "__main__":
    main()
