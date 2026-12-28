#!/usr/bin/env python3
"""Exercise the preview against the installed API and agent in the isolated lab."""
import argparse
import fcntl
import json
from pathlib import Path
import subprocess

from portable_http_vm import CURRENT, DRAFT, session

LIST = "/api/network/lan/reservations"
PREVIEW = LIST + "/preview"
HOSTS = Path("/etc/systemd/network/20-router-dhcp.hosts")
LEASES = Path("/var/lib/debian-router-lan/leases/dnsmasq.leases")


def evidence(request):
    files = []
    for path in [HOSTS, LEASES, HOSTS.with_name("20-lan.network")]:
        st = path.stat()
        files.append((st.st_uid, st.st_gid, st.st_mode, st.st_ino, st.st_mtime_ns, path.read_bytes()))
    meta, draft = request("GET", DRAFT)
    pid = subprocess.check_output(["systemctl", "show", "-P", "MainPID", "debian-router-lan-dnsmasq"])
    assert int(pid) > 0
    return files, pid, meta["ETag"], draft, request("GET", LIST)[1]


def batch(n):
    return [{"mac": f"02:AA:00:00:00:{i:02x}", "address": f"192.0.2.{i+10 if i<90 else i+11}"}
            for i in range(n)]


def check(request):
    def preview(data, code=200):
        h, raw = request("POST", PREVIEW, json.dumps(data).encode(), expected=(code,))
        assert h["Cache-Control"] == "no-store"
        return json.loads(raw)

    before = evidence(request)
    assert not json.loads(before[-1])["entries"]
    for count in (0, 32, 127, 128, 129):
        rows = batch(count)
        if count == 32:
            rows[29]["mac"] = "00:00:00:00:00:00"
        rejected = count in (32, 129)
        result = preview({"items": rows}, 422 if rejected else 200)
        assert result["valid"] is not rejected and len(result["rows"]) == count
        bad = [(r["index"], r["error"]) for r in result["rows"] if "error" in r]
        if rejected:
            assert result["final"] is None
            assert bad == [(30, "invalid_mac") if count == 32 else (129, "reservation_limit")]
        else:
            assert not bad and len(result["final"]) == count
    with Path("/var/lib/debian-router-agent/wan.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert preview({"items": []}, 409)["error"] == "reservation_changed"
    assert preview({"items": [], "mode": "replace"}, 400)["error"] == "invalid_reservation_batch"
    assert preview({"items": [dict(batch(1)[0], address="192.0.2.100")]}, 422)["rows"][0]["error"] == "lease_conflict"
    result = preview({"items": [{"mac": batch(1)[0]["mac"]}, {}]}, 422)
    assert [(r["index"], r["error"]) for r in result["rows"]] == [(1, "invalid_ipv4"), (2, "invalid_mac")]
    result = preview({"items": [dict(batch(1)[0], id="printer")]})
    assert result["rows"][0]["input_id"] == "printer" and result["rows"][0]["id"] == "host-02aa00000000"
    zone = json.loads(before[-1])["zone"]
    seen = dict(batch(1)[0], zone=zone, observed_address="192.0.2.100")
    assert preview({"items": [seen]}, 422)["rows"][0]["error"] == "device_unconfirmed"
    assert preview({"items": [], "expected_zone": "old-zone"}, 409)["error"] == "reservation_changed"
    assert before == evidence(request)
    print("PASS HTTPS 0/32/127/128/129, lock, implicit replacement refused, lease, files, service PID and draft")


def old_or_populated(request, previous):
    entries = json.loads(request("GET", LIST)[1])
    assert entries["managed"] and not entries["entries"] and HOSTS.read_bytes() == b""
    def change(method, body):
        body["expected_zone"] = entries["zone"]
        request(method, LIST, json.dumps(body).encode(), expected=(204,))

    row = batch(1)[0]
    row["mac"] = row["mac"].lower()
    change("POST", {"reservation": row})
    try:
        before = evidence(request)
        assert json.loads(before[-1])["entries"] == [row]
        if previous:
            request("POST", PREVIEW, b'{"items":[]}', expected=(404, 405))
        else:
            _, raw = request("POST", PREVIEW, json.dumps({"items": [row]}).encode())
            assert json.loads(raw)["final"] == [row]
            _, raw = request("POST", PREVIEW, b'{"mode":"replace","destructive":true,"items":[]}')
            assert json.loads(raw)["rows"][0]["action"] == "delete"
        assert before == evidence(request)
    finally:
        change("DELETE", {"previous_mac": row["mac"], "previous_address": row["address"]})
    assert not json.loads(request("GET", LIST)[1])["entries"] and not HOSTS.read_bytes()
    print("PASS single operations restored initial list, populated source unchanged, previous", previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--previous", action="store_true")
    args = parser.parse_args()
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    request = session(args.state_dir)
    try:
        if not args.previous:
            check(request)
        old_or_populated(request, args.previous)
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))
    if not args.previous:
        request("POST", PREVIEW, b'{"items":[]}', expected=(401,))
    print("PASS session closed")


if __name__ == "__main__":
    main()
