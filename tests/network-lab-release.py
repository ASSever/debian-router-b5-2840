#!/usr/bin/env python3
"""Install and probe a pinned router release inside the disposable lab VM."""

import argparse
import errno
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import re
import secrets
import sqlite3
import ssl
import subprocess
import urllib.error
import urllib.request


ORIGIN = "https://127.0.0.1:8081"
STATE = Path("/var/lib/debian-router-b5-2840")
CURRENT = Path("/opt/debian-router-b5-2840/current")


def install(installer, version):
    child, terminal = pty.fork()
    if child == 0:
        os.umask(0o022)
        os.execv("/bin/sh", ["sh", installer, "--install-version", version])
    output = bytearray()
    with os.fdopen(terminal, "rb", buffering=0) as tty:
        while True:
            try:
                data = tty.read(65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            output.extend(data)
    _, status = os.waitpid(child, 0)
    initial = re.search(rb"Initial password for admin: ([^\r\n]+)", output)
    if status:
        if initial:
            output = output.replace(initial[1], b"[redacted]")
        raise RuntimeError(output.decode(errors="replace")[-3500:])
    return initial[1].decode() if initial else None


def smoke(version, initial, password_file):
    if (CURRENT / "VERSION").read_text().strip() != version:
        raise RuntimeError("installed release differs from requested release")
    units = ["debian-router-" + unit for unit in ("api", "agent", "monitor", "sing-box")]
    subprocess.run(["systemctl", "is-active", *units], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["setpriv", "--regid=debian-router-agent", "--clear-groups",
                    str(CURRENT / "router-agent"), "request", "status"],
                   check=True, stdout=subprocess.DEVNULL)
    with sqlite3.connect(f"file:{STATE / 'router.db'}?mode=ro", uri=True) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("SQLite integrity check failed")

    tls = ssl.create_default_context(cafile=str(STATE / "tls" / "server.crt"))
    client = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=tls),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def request(method, path, status, payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        outgoing = urllib.request.Request(
            ORIGIN + path, body, {"Content-Type": "application/json", "Origin": ORIGIN}, method=method
        )
        try:
            with client.open(outgoing, timeout=10) as reply:
                actual, result = reply.status, reply.read()
        except urllib.error.HTTPError as error:
            actual, result = error.code, b""
        if actual != status:
            raise RuntimeError(f"{path}: expected HTTP {status}, got {actual}")
        return result

    request("GET", "/healthz", 200)
    if b"/assets/app.js" not in request("GET", "/", 200):
        raise RuntimeError("the UI entry point did not include its JavaScript bundle")
    if not request("GET", "/assets/app.js", 200):
        raise RuntimeError("empty JavaScript bundle")
    request("GET", "/api/dashboard", 401)
    if initial:
        replacement = secrets.token_urlsafe(27)
        request("POST", "/api/auth/login", 200, {"password": initial})
        request("GET", "/api/dashboard", 403)
        request("PUT", "/api/auth/password", 204,
                {"current_password": initial, "new_password": replacement})
        password_file.write_text(replacement)
    request("POST", "/api/auth/login", 200, {"password": password_file.read_text()})
    request("GET", "/api/dashboard", 200)
    print(f"PASS {version}: services, agent, SQLite, trusted HTTPS, UI assets and authenticated dashboard")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--installer", help="Path to the README installer already downloaded in the VM")
    parser.add_argument("--state-dir", required=True, type=Path, help="Private directory for this VM run")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root inside the lab VM")
    vm = subprocess.run(["systemd-detect-virt", "--vm"], text=True, capture_output=True, check=True)
    if vm.stdout.strip() not in ("kvm", "qemu"):
        parser.error("a disposable KVM/QEMU guest is required")
    os.umask(0o077)
    directory = args.state_dir
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o077:
        parser.error("the state directory must be private and root-owned")
    password_file = directory / "fixture-admin"
    if password_file.is_symlink():
        parser.error("the fixture password file must not be a symlink")
    smoke(args.version, install(args.installer, args.version) if args.installer else None, password_file)


if __name__ == "__main__":
    main()
