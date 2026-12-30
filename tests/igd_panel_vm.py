#!/usr/bin/env python3
"""Verify the IGD panel in a disposable, provisioned foundation KVM only."""
import copy
import fcntl
import json
import os
from io import BytesIO
from pathlib import Path
import subprocess as sp
import sys
import resource
import time
from zipfile import ZipFile

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import foundation_vm as x

UNIT = "b5-panel209.service"
CONTROL = Path("/run/debian-router-igd")
PERMISSIONS = Path("/var/lib/debian-router-agent/igd-permissions.json")
LAB = Path(__file__).resolve().with_name("igd_panel_lab.py")
API = "/api/network/firewall/igd"


def prop(key):
    return sp.check_output(["systemctl", "show", "-P", key, UNIT], text=True).strip()


def start(saved=False):
    assert PERMISSIONS.exists() == saved and prop("LoadState") == "not-found"
    CONTROL.mkdir(mode=0o700)
    sp.run(["systemd-run", "--unit=" + UNIT, "-q", "--collect",
            "-p", "PrivateNetwork=yes", "-p", "PrivateMounts=yes",
            "-p", "BindReadOnlyPaths=/run/lock/debian-router-install.lock",
            "-p", "BindPaths=" + str(CONTROL), "-p", "TemporaryFileSystem=/run:mode=0755",
            "-p", "RuntimeMaxSec=540s", "-p", "KillMode=control-group", "-p", "UMask=0077",
            "--", "/usr/bin/python3", "-IBu", str(LAB), "serve"], check=True)
    for _ in range(80):
        pid = prop("MainPID")
        if int(pid) > 1 and Path("/proc", pid, "root/run/b5-igd/ready").is_file():
            assert prop("PrivateNetwork") == prop("PrivateMounts") == "yes"
            return pid
        time.sleep(.2)
    raise RuntimeError("no isolated owner")


def step(pid, action):
    assert pid == prop("MainPID")
    sp.run(["nsenter", "-m", "-n", "-t", pid, "--", "/usr/bin/python3", "-IBu",
            str(LAB), action], check=True, timeout=30)


def finish(pid, stop=False):
    if stop:
        Path("/proc", pid, "root/run/b5-igd/stop").touch(exist_ok=False)
    else:
        step(pid, "finish")
    for _ in range(60):
        if prop("LoadState") == "not-found":
            break
        time.sleep(.25)
    assert prop("LoadState") == "not-found" and PERMISSIONS.exists() == stop
    log = sp.check_output(["journalctl", "-b", "-u", UNIT, "--no-pager", "-o", "cat", "-n", "5"])
    assert b"PASS original static rules and control flow, sockets and topology cleaned" in log
    CONTROL.rmdir()


def export(req, view):
    s = view()
    grant = s["grants"][0]["ID"]
    _, body = req("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
    pair = json.loads(body)
    permissions = s["permissions"]
    assert grant.encode() not in body
    for doc in (json.loads(pair["json"]), yaml.safe_load(pair["yaml"])):
        assert doc["sections"]["network"]["edge"]["igd"] == permissions
    permit = {"password": (x.PRIVATE / "fixture-admin").read_text(), "action": "backup"}
    for _ in range(6):
        req("POST", "/api/auth/archive-permit", json.dumps(permit).encode(), expected=(204,))
        headers, archive = req("POST", "/api/backup", expected=(200, 409))
        if headers["Content-Type"] == "application/zip":
            break
        assert json.loads(archive).get("error") == "snapshot_busy"
        time.sleep(.4)
    with ZipFile(BytesIO(archive)) as files:
        assert all(grant.encode() not in files.read(n) for n in files.namelist())
        path, = [n for n in files.namelist() if n.endswith("/igd-permissions.json")]
        assert json.loads(files.read(path)) == permissions
    assert view()["grants"][0]["ID"] == grant
    print("PASS live policy only, JSON/YAML/ZIP")
    return yaml.safe_load(pair["yaml"])["sections"]["network"]["edge"]["igd"]


def restore(policy, view, change, pid):
    x.ORIGINAL_ACCESS = x.mixed_groups()
    for _ in range(2):
        before = x.current()
        candidate = copy.deepcopy(before)
        candidate["candidate"]["sections"]["network"]["edge"]["igd"] = policy
        request = dict(candidate, apply_linked=True, replace_profiles=True)
        assert x.call("preview", body=request)["owners"] == ["firewall"]
        key = x.start(request)
        x.probe()
        proof = dict(gateway=x.BASE + ".1", trusted_https=True, client_verified=True)
        assert x.call("confirm", key, body=proof)["stage"] == "confirmed"
        x.clean(key, candidate, "confirmed")
        assert view()["permissions"] == policy and view()["state"] == "off"
        assert not view()["grants"] and not change("enable")["grants"]
        step(pid, "closed")
        assert change("disable")["state"] == "off"
        assert change("reset")["permissions"] is None and x.current() == before
    print("PASS repeated linked policy import without activation or restored ports")


def exercise(req, pid):
    def view():
        return json.loads(req("GET", API)[1])

    def change(action, expected=(200,), **fields):
        if "revision" not in fields:
            fields["revision"] = view()["revision"]
        fields.update(action=action, confirm=True)
        return json.loads(req("POST", API, json.dumps(fields).encode(), expected=expected)[1])

    step(pid, "off")
    assert view()["state"] == "off"
    # Stop writes before the first byte and after a short temporary write.
    owner = int(Path("/proc", pid, "root/run/b5-igd/ready").read_text())
    proc = Path("/proc", str(owner))
    assert (proc / "exe").samefile(x.CURRENT / "router-agent")
    assert (proc / "cmdline").read_bytes().split(b"\0")[1:3] == [b"igd-lease", b"--panel"]
    assert (proc / "cgroup").read_bytes() == Path("/proc", pid, "cgroup").read_bytes()
    for limit in (0, 8):
        previous = resource.prlimit(owner, resource.RLIMIT_FSIZE)
        try:
            resource.prlimit(owner, resource.RLIMIT_FSIZE, (limit, previous[1]))
            change("allow", expected=(503,), device="a")
        finally:
            resource.prlimit(owner, resource.RLIMIT_FSIZE, previous)
        assert not PERMISSIONS.exists() and not list(PERMISSIONS.parent.glob(".router-wan-*"))
        assert view()["permissions"] is None
        step(pid, "off")
    print("PASS failed writes at 0 and 8 bytes, no partial policy")
    saved = change("allow", device="a")["permissions"]
    assert change("enable")["state"] == "active"
    step(pid, "add-a")
    finish(pid, stop=True)
    assert view()["state"] == "offline" and view()["permissions"] == saved
    pid = start(saved=True)
    assert view()["state"] == "off" and not view()["grants"]
    assert view()["permissions"] == saved and change("reset")["permissions"] is None
    print("PASS stopped after commit, policy retained, listeners and grants gone")
    rev = view()["revision"]
    change("enable", expected=(409,))
    for bad in [{}, dict(action="allow", revision=rev, device="a", confirm=False),
                dict(action="allow", revision=rev, device="c", confirm=True),
                dict(action="revoke", revision=rev, id="all", confirm=True)]:
        req("POST", API, json.dumps(bad).encode(), expected=(400,))
    assert view()["revision"] == rev and not PERMISSIONS.exists()
    assert change("allow", device="a")["permissions"] == {"client_a": True, "client_b": False}
    change("allow", device="b", revision=rev, expected=(409,))
    assert change("allow", device="b")["permissions"]["client_b"]
    assert change("enable")["state"] == "active"
    step(pid, "add-a")
    step(pid, "conflict")
    policy = export(req, view)
    old = view()["grants"][0]["ID"]
    assert not change("revoke", id=old)["grants"]
    step(pid, "closed")
    step(pid, "add-a")
    after = view()
    assert len(after["grants"]) == 1 and after["grants"][0]["ID"] != old
    change("revoke", id=old, expected=(409,))
    assert view()["grants"] == after["grants"]
    deny = change("deny", device="a")
    assert not deny["grants"] and not deny["permissions"]["client_a"]
    step(pid, "block-a")
    step(pid, "add-b")
    rev = view()["revision"]
    with open("/run/lock/debian-router-install.lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert change("disable", revision=rev)["state"] == "off"
    step(pid, "off")
    assert change("reset")["permissions"] is None
    print("PASS stale policy, stale ID, denial, shutdown under exclusive lock")
    restore(policy, view, change, pid)
    finish(pid)


def main():
    if not __debug__ or os.geteuid() or os.uname().nodename != "b5-step96":
        raise RuntimeError("dedicated disposable KVM required")
    req = x.session(x.PRIVATE)
    try:
        pid = start()
        exercise(req, pid)
    finally:
        req("DELETE", "/api/auth/session", expected=(204,))
    print("PASS isolated IGD panel")


if __name__ == "__main__":
    main()
