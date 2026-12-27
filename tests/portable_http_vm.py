#!/usr/bin/env python3
"""Check installed file handling and the legacy dry run in a disposable KVM."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ORIGIN = "https://127.0.0.1:8081"
CURRENT = Path("/opt/debian-router-b5-2840/current")
STATE = Path("/var/lib/debian-router-b5-2840")
VALIDATE = "/api/config/validate"
DRAFT = "/api/config/desired"


def session(directory):
    if os.geteuid() or subprocess.check_output(["systemd-detect-virt"], text=True).strip() != "kvm":
        raise RuntimeError("root in disposable KVM required")
    if directory.is_symlink() or directory.stat().st_uid or directory.stat().st_mode & 0o077:
        raise RuntimeError("private root-owned fixture directory required")
    password = directory / "fixture-admin"
    if password.is_symlink() or not password.is_file() or password.stat().st_uid or password.stat().st_mode & 0o077:
        raise RuntimeError("private lab fixture required")
    tls = ssl.create_default_context(cafile=str(STATE / "tls/server.crt"))
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def request(method, path, body=None, media="application/json", headers=None, expected=(200,)):
        fields = {"Origin": ORIGIN, "Content-Type": media, "X-Router-Passive": "1"}
        fields.update(headers or {})
        req = urllib.request.Request(ORIGIN + path, body, fields, method=method)
        for attempt in range(5):
            try:
                reply = client.open(req, timeout=30)
            except urllib.error.HTTPError as error:
                reply = error
            with reply:
                if reply.status == 409 and 409 not in expected and attempt < 4:
                    print("Retry after conflicting read")
                    time.sleep(0.35)
                    continue
                if reply.status not in expected:
                    raise RuntimeError(path, reply.status)
                return reply.headers, reply.read()

    request("POST", "/api/auth/login", json.dumps({"password": password.read_text()}).encode())
    return request


def comparison(request, pair, unavailable):
    path = "/api/config/compare"
    data = pair["json"].encode()
    if unavailable:
        request("POST", path, data, expected=(404, 405))
        return
    headers, body = request("POST", path, data)
    plan = json.loads(body)
    tag = headers["ETag"]
    assert tag == '"' + plan["receipt"] + '"' and headers["Cache-Control"] == "no-store"
    assert plan["mode"] == "preview" and plan["rows"] == [] and plan["deletions"] == 0
    condition = {"If-Match": tag}
    _, retry = request("POST", path, pair["yaml"].encode(), "application/yaml", condition)
    assert retry == body
    doc = json.loads(data)
    reordered = json.dumps(doc, sort_keys=True).encode()
    _, retry = request("POST", path, reordered, headers=condition)
    assert retry == body
    system = doc["sections"]["services"]["system"]
    old = system["hostname"]
    system["hostname"] = "file-preview-lab" if old != "file-preview-lab" else "other-lab"
    changed = json.dumps(doc).encode()
    _, rejected = request("POST", path, changed, headers=condition, expected=(412,))
    replacement = json.loads(rejected)
    assert replacement["error"] == "preview_stale"
    new = replacement["preview"]
    assert new["receipt"] != plan["receipt"] and new["deletions"] == 0
    row, = new["rows"]
    assert row["number"] == 1 and row["owner"] == "system" and row["action"] == "change"
    assert row["path"] == "sections.services.system.hostname"
    assert row["before"] == old and row["after"] == system["hostname"]
    _, retry = request("POST", path, changed, headers={"If-Match": '"' + new["receipt"] + '"'})
    assert json.loads(retry) == new
    request("POST", path, data, headers={"If-Match": "*"}, expected=(400,))
    request("POST", path, b'PK', media="application/zip", expected=(415,))
    print("PASS identical JSON, YAML and sorted keys, exact receipt, one name change, rejected stale tag")


def validation(request, previous, without_comparison):
    head, body = request("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
    assert head["Cache-Control"] == "no-store"
    pair = json.loads(body)
    assert set(pair) == {"json", "yaml"}
    for kind in ("json", "yaml"):
        data = pair[kind].encode()
        media = "application/" + kind
        if previous:
            request("POST", VALIDATE, data, media, expected=(404, 405))
            continue
        headers, result = request("POST", VALIDATE, data, media)
        assert headers["Cache-Control"] == "no-store"
        assert json.loads(result) == {"valid": True, "issues": [], "truncated": False}
    if not previous:
        comparison(request, pair, without_comparison)
        example = Path(__file__).resolve().parents[1] / "backend/internal/portable/testdata/validation/three.yaml"
        _, result = request("POST", VALIDATE, example.read_bytes(), "application/yaml", expected=(422,))
        errors = [(i["code"], i["line"], i["column"]) for i in json.loads(result)["issues"]]
        assert errors == [("unknown_field", 4, 3), ("boolean_required", 15, 16), ("address_in_use", 23, 20)]
        assert b"unknown_example" not in result and b"192.0.2." not in result
    _, after = request("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
    assert body == after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--previous", action="store_true", help="verify rollback to the JSON/YAML export-only API")
    parser.add_argument("--without-comparison", action="store_true", help="verify rollback to validation alone")
    args = parser.parse_args()
    assert (CURRENT / "VERSION").read_text().strip() == args.version
    request = session(args.state_dir)
    try:
        meta, before = request("GET", DRAFT)
        etag = meta["ETag"]
        assert etag
        validation(request, args.previous, args.without_comparison)
        request("PUT", DRAFT + "?dry_run=1", b'{"version":1,"wan":{"mode":"dhcp"}}', headers={"If-Match": etag})
        meta, after = request("GET", DRAFT)
        assert etag == meta["ETag"] and before == after
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))
    request("GET", DRAFT, expected=(401,))
    print("PASS installed HTTPS pair, validation", "absent" if args.previous else "checked",
          "legacy ETag and dry run unchanged, session closed")


if __name__ == "__main__":
    main()
