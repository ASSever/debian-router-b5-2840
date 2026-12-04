#!/usr/bin/env python3
"""Verify protected network reads from a disposable VM LAN or SSH tunnel."""

import argparse
import http.cookiejar
import json
from pathlib import Path
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Trusted HTTPS origin of the lab router")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--password-file", type=Path, required=True,
                        help="Private synthetic administrator password for the lab")
    parser.add_argument("--interface", required=True, help="Fixture WAN interface")
    parser.add_argument("--lease", required=True, help="Expected WAN DHCP address with prefix")
    parser.add_argument("--r62-baseline", action="store_true")
    args = parser.parse_args()
    parsed = urllib.parse.urlsplit(args.origin)
    if parsed.scheme != "https" or not parsed.hostname or parsed.path or parsed.query or parsed.fragment:
        parser.error("provide a bare HTTPS origin")
    mode = args.password_file.lstat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        parser.error("the password must be a private regular file")
    tls = ssl.create_default_context(cafile=str(args.ca))

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=tls),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def request(method, path, status, payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        outgoing = urllib.request.Request(
            args.origin + path, body,
            {"Origin": args.origin, "Content-Type": "application/json"}, method=method,
        )
        try:
            response = client.open(outgoing, timeout=9)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if response.code != status:
                raise RuntimeError(f"{method} {path}: expected HTTP {status}, got {response.code}")
            if response.headers.get("Cache-Control") != "no-store":
                raise RuntimeError(f"{path}: missing no-store")
            if response.headers.get("Access-Control-Allow-Origin"):
                raise RuntimeError(f"{path}: unexpected CORS origin")
            return json.load(response) if method != "HEAD" and status != 204 else None

    def anonymous_reads():
        expected = 200 if args.r62_baseline else 401
        for path in (interfaces, dhcp):
            response = request("GET", path, expected)
            if expected == 401 and response != {"error": "unauthorized"}:
                raise RuntimeError(f"{path}: unexpected unauthenticated response")
            request("HEAD", path, expected)

    interfaces = "/api/network/interfaces"
    dhcp = "/api/network/dhcp?" + urllib.parse.urlencode({"interface": args.interface})
    if request("GET", "/healthz", 200) != {"status": "ok"}:
        raise RuntimeError("public health returned more than its minimal status")
    anonymous_reads()
    login = request("POST", "/api/auth/login", 200, {"password": args.password_file.read_text()})
    if login != {"must_change_password": False}:
        raise RuntimeError("the lab administrator password was not changed")
    inventory = request("GET", interfaces, 200)["interfaces"]
    if args.interface not in {interface["name"] for interface in inventory}:
        raise RuntimeError("WAN interface is missing from inventory")
    lease = request("GET", dhcp, 200)
    if lease["interface"] != args.interface or lease["lease_state"] != "leased" or args.lease not in lease["addresses"]:
        raise RuntimeError("the API did not report the expected WAN lease")
    request("GET", "/api/network/lan", 200)
    request("DELETE", "/api/auth/session", 204)
    anonymous_reads()
    print(f"PASS {args.origin}: minimal health, login, inventory, DHCP lease and logout policy")


if __name__ == "__main__":
    main()
