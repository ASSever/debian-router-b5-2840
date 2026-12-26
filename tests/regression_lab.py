"""One named scenario on the project's disposable two-segment KVM fixture."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ORIGIN = "https://127.0.0.1:8081"
PRIVATE = Path("/var/lib/stage67-private")


def guard():
    def output(*cmd):
        return subprocess.check_output(cmd, text=True).strip()

    if not __debug__ or os.geteuid() or socket.gethostname() != "b5-step96":
        raise RuntimeError("Requires the disposable project VM with assertions enabled")
    if output("systemd-detect-virt", "--vm") != "kvm":
        raise RuntimeError("KVM required")
    if not {"stage67-lan", "stage67-wan"} <= {p.name for p in Path("/run/netns").iterdir()}:
        raise RuntimeError("Missing isolated peers")
    if output("stat", "-c", "%u:%a", PRIVATE) != "0:700":
        raise RuntimeError("Unsafe fixture directory")
    os.umask(0o077)


def authenticated():
    tls = ssl.create_default_context(cafile="/var/lib/debian-router-b5-2840/tls/server.crt")
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def request(path, status=200, method="GET", body=None, retries=8):
        if not path.startswith("/api/"):
            raise ValueError("Expected local API")
        data = json.dumps(body).encode() if body is not None else None
        outgoing = urllib.request.Request(
            ORIGIN + path, data=data, method=method,
            headers={"Content-Type": "application/json", "Origin": ORIGIN},
        )
        try:
            with client.open(outgoing, timeout=24) as response:
                actual, result = response.status, response.read()
        except urllib.error.HTTPError as error:
            actual, result = error.code, error.read()
        if method == "GET" and actual == 503 and retries:
            time.sleep(.35)
            return request(path, status, method, body, retries - 1)
        if actual != status:
            raise AssertionError((method, path.split("?")[0], actual, status))
        return json.loads(result) if result else {}

    request("/api/auth/login", 200, "POST", {"password": (PRIVATE / "fixture-admin").read_text()})
    return request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=["status", "dns", "dns-path", "dns-recovery",
                                        "ap", "sqm", "paths", "recovery", "zapret"])
    parser.add_argument("--baseline", action="store_true", help="Expect the original system DNS timeout")
    parser.add_argument("--lease-dns", help="Server from DHCP option 6 of the isolated LAN client")
    args = parser.parse_args()
    case = args.case
    if args.baseline and case != "dns-recovery":
        parser.error("--baseline requires dns-recovery")
    if case == "dns-path":
        import dns_path_lab
        if args.lease_dns != dns_path_lab.SERVER:
            parser.error("Supply the option 6 value from the stage67-lan lease")
    elif args.lease_dns:
        parser.error("--lease-dns requires dns-path")
    guard()
    request = authenticated()
    if case == "status":
        for path in (
            "/api/auth/session",
            "/api/auth/sessions",
            "/api/backup/schedule",
            "/api/config/audit",
            "/api/config/desired",
            "/api/containers",
            "/api/dashboard",
            "/api/ddns",
            "/api/diagnostics/journal",
            "/api/diagnostics/lab",
            "/api/diagnostics/probe",
            "/api/diagnostics/report",
            "/api/lan-tls",
            "/api/monitor",
            "/api/mqtt",
            "/api/network/dhcp?interface=enp1s0",
            "/api/network/firewall",
            "/api/network/firewall/rules",
            "/api/network/interfaces",
            "/api/network/lan",
            "/api/network/lan/devices",
            "/api/network/lan/dns",
            "/api/network/lan/leases",
            "/api/network/lan/neighbors",
            "/api/network/lan/reservations",
            "/api/network/lan/segments",
            "/api/network/roles",
            "/api/network/routing",
            "/api/network/sqm",
            "/api/network/transaction",
            "/api/network/wan/line",
            "/api/network/wan/pppoe",
            "/api/network/wan/profile",
            "/api/network/wan/status",
            "/api/proxy/profile",
            "/api/proxy/subscription",
            "/api/services",
            "/api/system",
            "/api/system/update",
            "/api/vpn/status",
            "/api/zapret/status",
        ):
            request(path)
            print("PASS GET", path)
    elif case == "dns-path":
        dns_path_lab.check(request, args.lease_dns)
    elif case == "dns-recovery":
        import dns_recovery_lab
        dns_recovery_lab.check(request, args.baseline)
    elif case in ("paths", "recovery"):
        import paths_lab
        import recovery_lab

        def current():
            return request("/api/proxy/profile")

        def apply(profile):
            request("/api/proxy/profile", 200, "PUT", profile)
            assert current() == profile

        module = paths_lab if case == "paths" else recovery_lab
        module.check(request, current, apply)
    else:
        import external_ap_lab
        import resolver_lab
        import sqm_lab
        import zapret_lab

        modules = {"dns": resolver_lab, "ap": external_ap_lab, "sqm": sqm_lab, "zapret": zapret_lab}
        modules[case].check(request)
    print("PASS regression", case)


if __name__ == "__main__":
    main()
