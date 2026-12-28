"""Read-only preflight against an operator-provided synthetic KVM snapshot."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from portable_http_vm import CURRENT, session

STATE = Path("/var/lib/private/debian-router-b5-2840")
VAULT = Path("/var/lib/debian-router-transfer")
FIXTURE = Path("/var/lib/stage67-private")


def protected(path):
    stat = path.lstat()
    assert path.is_file() and not path.is_symlink() and not stat.st_uid and not stat.st_mode & 0o077
    return path.read_bytes()


def evidence():
    result = {}
    for folder in (STATE, VAULT, Path("/var/lib/debian-router-agent"),
                   Path("/etc/systemd/network"), Path("/etc/debian-router-b5-2840")):
        for path in folder.rglob("*"):
            if not path.is_file() or path.name.startswith("metrics."):
                continue
            st = path.lstat()
            result[path] = (st.st_uid, st.st_gid, st.st_mode, st.st_ino, st.st_mtime_ns,
                            hashlib.sha256(path.read_bytes()).digest())
    return result


def control():
    request = session(FIXTURE)
    try:
        request("GET", "/api/dashboard")
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))


def invoke(mode, inputs, data=b"", success=True):
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        cmd = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe"]
        for option in ("User=root", "Group=root", "SupplementaryGroups=debian-router-agent", "ProtectSystem=strict",
                       "NoNewPrivileges=yes", "PrivateTmp=yes", "UMask=0077", "LimitCORE=0"):
            cmd.extend(["-p", option])
        for name, value in inputs.items():
            f = Path(tmp) / name
            f.write_bytes(value)
            cmd.extend(["-p", f"LoadCredential=transfer.{name}:{f}"])
        cmd.extend(["-E", f"STATE_DIRECTORY={STATE}", str(CURRENT / "router-api"),
                    "transfer", mode, "--confirm"])
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=60)
        if (proc.returncode == 0) != success:
            reason = "no-report"
            if mode != "ports" and proc.stdout:
                reason = json.loads(proc.stdout).get("obstacles")
            raise RuntimeError(mode, proc.returncode, reason)
        if not success:
            return json.loads(proc.stdout) if proc.stdout else {}
        assert not proc.stderr
        return json.loads(proc.stdout)


def plan_test(src, manifest, virgin):
    control()
    inputs = {"admin": protected(FIXTURE / "fixture-admin"), "package": protected(manifest),
              "identity": protected(src / "identity"), "sha256": protected(src / "sha256")}
    data = protected(src / "snapshot.age")
    assert hashlib.sha256(data).hexdigest() == inputs["sha256"].decode().strip()
    before = evidence()
    ports = invoke("ports", {"admin": inputs["admin"]})
    assert ports["wan_device_id"] != ports["lan_device_id"]
    assert before == evidence()
    report = invoke("plan", inputs, data)
    assert report["readiness"] == "partial" and "role_confirmation" in report["obstacles"]
    assert report["package_checked"] and len(report["coverage"]) == 36
    assert report["snapshot_version"] == 5 and report["target_schema"] == 4
    assert report["archive_schema"] == 2 and report["source_schema"] == 4
    assert report["dependencies"]["sessions"] == "never"
    assert report["dependencies"]["admin"] == "local-only"
    assert before == evidence()

    def encode(pair):
        return json.dumps(pair, separators=(",", ":")).encode()

    inputs["ports"] = encode(ports)
    result = invoke("plan-selected", inputs, data)
    print("Selected pair", result["readiness"], result["obstacles"], flush=True)
    assert result["ports"] == "confirmed-target-pair"
    if virgin:
        assert result["readiness"] == "partial" and "initial_lan_required" in result["obstacles"]
        assert "component.lan-dns" in result["obstacles"] and not result["candidate_checked"]
    else:
        assert result["readiness"] == "full" and result["candidate_checked"]
        assert not result["obstacles"] and not result.get("changes")
    assert result == invoke("plan-selected", inputs, data)
    assert before == evidence()
    bad = dict(ports, wan_device_id=ports["lan_device_id"])
    for name, value, reason in [
        ("ports", encode(bad), "role_mismatch"),
        ("identity", secrets.token_hex(24).encode(), "recipient_or_integrity"),
        ("sha256", b"0" * 64, "source_digest"),
        ("package", b"{}", "target_package"),
        ("admin", secrets.token_hex(22).encode(), None),
        ("identity", None, None),
    ]:
        invalid = dict(inputs)
        if value is None:
            del invalid[name]
        else:
            invalid[name] = value
        failure = invoke("plan-selected", invalid, data, False)
        if reason:
            assert failure["readiness"] == "impossible" and reason in failure["obstacles"]
        else:
            assert failure == {}
        assert before == evidence()
    with Path("/run/lock/debian-router-management.lock").open("rb") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        blocked = invoke("plan-selected", inputs, data, False)
        assert blocked["readiness"] == "impossible" and "management_access" in blocked["obstacles"]
    with Path("/var/lib/debian-router-agent/wan.lock").open("rb") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert invoke("plan-selected", inputs, data, False)["readiness"] == "impossible"
    assert before == evidence() and not list(VAULT.iterdir())
    control()
    print("PASS local TLS, port selection, repeat, refusal, lock, unchanged private state")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--virgin", action="store_true")
    args = parser.parse_args()
    if os.geteuid() or subprocess.check_output(["systemd-detect-virt"]).strip() != b"kvm":
        parser.error("requires root on a disposable KVM guest")
    if (CURRENT / "VERSION").read_text().strip() != args.version:
        parser.error("unexpected target version")
    os.umask(0o077)
    src = Path("/run/clean183")
    if src.is_symlink() or src.stat().st_uid or src.stat().st_mode & 0o077:
        parser.error("private fixture directory required")
    VAULT.mkdir(mode=0o700)
    try:
        plan_test(src, src / "package", args.virgin)
    finally:
        VAULT.rmdir()
