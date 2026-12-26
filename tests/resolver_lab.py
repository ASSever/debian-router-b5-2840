"""Synthetic DNS in the disposable Debian release VM only."""
import os
from pathlib import Path
import socket
import socketserver
import subprocess as sp
import sys
import tempfile
import threading
import time

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

API = "/api/network/lan/dns"
UNIT = "debian-router-resolver"
WAN = ["ip", "netns", "exec", "stage67-wan"]
LAN = ["ip", "netns", "exec", "stage67-lan"]
PRIMARY = "100.76.10.53"
SECONDARY = "2001:db8:64:2::53"


def guard():
    assert socket.gethostname() == "b5-step96"
    assert sp.check_output(["systemd-detect-virt"], text=True).strip() == "kvm"


def serve(address, log, observe=None, drop=None):
    secondary = address == SECONDARY

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            tcp = isinstance(self.request, socket.socket)
            if tcp:
                stream = self.request.makefile("rb")
                data = stream.read(int.from_bytes(stream.read(2)))
            else:
                data, sock = self.request
            query = dns.message.from_wire(data)
            name = query.question[0].name.to_text()
            if observe:
                observe("request", query, tcp)
            with log.open("a") as out:
                print("tcp" if tcp else "udp", name, file=out)
                if any(option.otype == 8 for option in query.options):
                    print("client-metadata", file=out)
            if drop and drop(name, tcp):
                return
            if name.startswith("timeout.") and not secondary:
                return
            result = dns.message.make_response(query)
            result.flags |= dns.flags.RA
            if name.startswith("missing."):
                result.set_rcode(dns.rcode.NXDOMAIN)
            elif name.startswith("bad.") and not secondary:
                result.id ^= 1
            elif name.startswith("down.") and not secondary:
                result.set_rcode(dns.rcode.SERVFAIL)
            elif name.startswith("truncate.") and not tcp:
                result.flags |= dns.flags.TC
            else:
                value = "192.0.2.54" if secondary else "192.0.2.53"
                if query.question[0].rdtype == 28:
                    value = "2001:db8::53"
                result.answer.append(dns.rrset.from_text(
                    name, 120, "IN", query.question[0].rdtype, value))
            wire = result.to_wire()
            if tcp:
                self.request.sendall(len(wire).to_bytes(2) + wire)
            else:
                sock.sendto(wire, self.client_address)
            if observe:
                observe("reply", result, tcp)

    servers = []
    for kind in (socketserver.UDPServer, socketserver.TCPServer):
        kind.address_family = socket.AF_INET6 if secondary else socket.AF_INET
        kind.allow_reuse_address = True
        server = kind((address, 53), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    log.touch()
    time.sleep(600)


def dig(name, expected, kind="A", tcp=False, dest="192.0.2.1", *, source=None):
    bind = ["-b", source] if source else []
    result = sp.check_output(LAN + ["dig", *bind, "@" + dest, name, kind, "+tries=1",
                              "+time=6", "+tcp" if tcp else "+notcp"], text=True)
    assert expected in result, (name, expected, result[:350])


def save(request, config, status=204):
    revision = request(API)["revision"]
    request(API, status, "PUT", dict(config, revision=revision))
    if status == 204:
        assert request(API)["config"] == config
    return revision


def health(request, expected):
    for _ in range(20):
        if request(API).get("health") == expected:
            return
        time.sleep(.15)
    raise AssertionError(("resolver status", expected, request(API).get("health")))


def check(request):
    guard()
    original = request(API)["config"]
    system_dns = Path("/etc/resolv.conf").read_bytes()
    profile = dict(original, primary=PRIMARY, backup=SECONDARY,
                   resolver=dict(transport="udp", fallback="secondary"),
                   records=[dict(name="host.home.arpa", address="192.0.2.11"),
                            dict(name="host.home.arpa", address="2001:db8::11")])
    servers, addresses = [], []
    # The fixture routes forwarded IPv6 in the LAN table only. Supply a
    # temporary on-link host route for the router's own synthetic upstream.
    route = [SECONDARY + "/128", "dev", "enp1s0"]
    added = False
    with tempfile.TemporaryDirectory() as root:
        first, second = [Path(root) / n for n in ("primary", "secondary")]
        try:
            sp.check_call(["ip", "-6", "route", "add", *route])
            added = True
            for address, log in [(PRIMARY + "/24", first), (SECONDARY + "/64", second)]:
                sp.check_call(["ip", "-n", "stage67-wan", "addr", "add", address,
                               "dev", "peer"] + (["nodad"] if ":" in address else []))
                addresses.append(address)
                servers.append(sp.Popen(WAN + ["python3", __file__, address.split("/")[0], str(log)]))
            for _ in range(50):
                if first.exists() and second.exists():
                    break
                time.sleep(.1)
            assert all(p.poll() is None for p in servers)
            for addr in ["127.0.0.1", "192.0.2.1", "100.76.10.100", SECONDARY, "bootstrap.test"]:
                save(request, dict(profile, primary=addr), 400)
            stale = save(request, profile)
            request(API, 409, "PUT", dict(original, revision=stale))
            health(request, "idle")
            dig("host.home.arpa", "192.0.2.11")
            dig("host.home.arpa", "2001:db8::11", "AAAA", True, "2001:db8:64:1::1")
            dig("absent.home.arpa", "NXDOMAIN")
            assert "home.arpa" not in first.read_text() + second.read_text()
            dig("cache.example.test", "192.0.2.53")
            dig("cache.example.test", "192.0.2.53")
            assert first.read_text().count("cache.example.test") == 1
            health(request, "primary")
            leases = Path("/var/lib/debian-router-lan/leases/dnsmasq.leases")
            old = leases.read_bytes()
            request(API + "/clear-cache", 204, "POST")
            time.sleep(.3)
            dig("cache.example.test", "192.0.2.53")
            assert old and old == leases.read_bytes()
            assert first.read_text().count("cache.example.test") == 2
            dig("truncate.example.test", "192.0.2.53")
            assert "tcp truncate." in first.read_text()
            dig("missing.example.test", "NXDOMAIN")
            assert "missing." not in second.read_text()
            for reason in ("timeout", "down", "bad"):
                dig(reason + ".example.test", "192.0.2.54")
                health(request, "secondary")
            print("PASS DNS local A/AAAA, cache + leases, TC retry, NXDOMAIN, timeout, SERVFAIL, bad ID, IPv6 backup")
            sp.check_call(["systemctl", "restart", UNIT])
            dig("restored.example.test", "192.0.2.53")
            health(request, "primary")
            save(request, dict(profile, backup="", resolver=dict(transport="tcp", fallback="closed")))
            dig("tcp.example.test", "2001:db8::53", "AAAA", True)
            assert "tcp tcp.example.test" in first.read_text()
            dig("down.closed.test", "SERVFAIL")
            health(request, "failed")
            assert "down.closed" not in second.read_text()
            for protocol in ("+tcp", "+notcp"):
                assert sp.run(WAN + ["dig", "@100.76.10.100", "blocked.test", "+tries=1",
                                    "+time=1", protocol], stdout=sp.DEVNULL).returncode
            print("PASS DNS restart, TCP closed, stale, loops and WAN rejected")
            import encrypted_dns_lab
            encrypted_dns_lab.check(request, profile, Path(root))
            import split_dns_lab
            split_dns_lab.check(request, profile, Path(root))
            import filter_lab
            filter_lab.check(request, profile, Path(root))
        finally:
            if request(API)["config"] != original:
                save(request, original)
            for proc in servers:
                proc.terminate()
                proc.wait(timeout=5)
            if added:
                sp.check_call(["ip", "-6", "route", "del", *route])
            for address in addresses:
                sp.check_call(["ip", "-n", "stage67-wan", "addr", "del", address, "dev", "peer"])
    assert sp.run(["systemctl", "is-active", "--quiet", UNIT]).returncode
    assert Path("/etc/resolv.conf").read_bytes() == system_dns
    dig("router.home.arpa", "192.0.2.1")
    print("PASS DNS original policy, resolver stopped, Debian DNS unchanged")


if __name__ == "__main__":
    guard()
    serve(sys.argv[1], Path(sys.argv[2]))
