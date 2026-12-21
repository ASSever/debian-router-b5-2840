"""Client filtering and opt-in list import inside the disposable release KVM."""
import hashlib
import http.server
from pathlib import Path
import ssl
import subprocess as sp
import threading
import time

from resolver_lab import API, LAN, dig, guard, save


def import_list(request, root):
    # Synthetic HTTPS origin on the guest loopback. Never contact an external list.
    address = "11.96.0.2"
    hostname = "lists.lab.test"
    endpoint = API + "/list-preview"
    hosts = Path("/etc/hosts")
    before = hosts.read_bytes()
    trust = Path("/usr/local/share/ca-certificates/dns-list-disposable.crt")
    key = root / "list-key"
    assert not trust.exists() and hostname.encode() not in before

    class Feed(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(307)
                self.send_header("Location", "https://" + hostname + "/list")
            else:
                self.send_response(200)
            self.end_headers()
            self.wfile.write(payload)

    def check(code, path="/list", digest=None):
        data = dict(url="https://" + hostname + path,
                    sha256=digest or hashlib.sha256(payload).hexdigest())
        return request(endpoint, code, "POST", data)

    initial = request(API)["revision"]
    server = None
    sp.check_call(["ip", "addr", "add", address + "/32", "dev", "lo"])
    try:
        hosts.write_bytes(before + f"\n{address} {hostname}\n".encode())
        sp.check_call(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
                       "-days", "1", "-keyout", str(key), "-out", str(trust),
                       "-subj", "/CN=" + hostname, "-addext", "subjectAltName=DNS:" + hostname],
                      stderr=sp.DEVNULL)
        sp.check_call(["update-ca-certificates"], stdout=sp.DEVNULL)
        server = http.server.ThreadingHTTPServer((address, 443), Feed)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(trust, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        payload = b"# fixture\nAds.example.test.\n"
        assert check(200)["names"] == ["ads.example.test"]
        check(400, digest="0" * 64)
        check(400, "/redirect")
        for payload in [b"bad name", b"x" * 131073, b"example.test\n" * 4097]:
            check(400)
        request(endpoint, 400, "POST", dict(url="https://127.0.0.1/list", sha256="0" * 64))
        assert request(API)["revision"] == initial
    finally:
        if server:
            server.shutdown()
            server.server_close()
        hosts.write_bytes(before)
        sp.check_call(["ip", "addr", "del", address + "/32", "dev", "lo"])
        trust.unlink(missing_ok=True)
        sp.check_call(["update-ca-certificates", "--fresh"], stdout=sp.DEVNULL)
    print("PASS 113 HTTPS/SHA256 preview, redirect, digest, malformed, oversized and private address rejected")


def check(request, base, root):
    guard()
    policy = dict(allow=["ok.ads.example.test"], block=["ads.example.test", "host.home.arpa"],
                  scopes=["192.0.2.0/25", "2001:db8:64:1::100/120"])
    settings = dict(base["resolver"], filter=policy)
    profile = dict(base, resolver=settings)
    save(request, profile)
    revision = request(API)["revision"]
    import_list(request, root)
    for invalid in [dict(policy, scopes=["invalid"]), dict(policy, block=["bad name"]),
                    dict(policy, block=["x.test"] * 4097),
                    dict(policy, block=[str(i) + "a" * 45 + ".test" for i in range(3000)])]:
        save(request, dict(profile, resolver=dict(settings, filter=invalid)), 400)
        assert request(API)["revision"] == revision
    dig("host.home.arpa", "192.0.2.11")
    dig("ok.ads.example.test", "192.0.2.53")
    dig("sub.ok.ads.example.test", "192.0.2.53")
    dig("deny.ads.example.test", "REFUSED")
    # After an RA the kernel may prefer a SLAAC address outside the policy's /120.
    dig("v6.ads.example.test", "REFUSED", "AAAA", True, "2001:db8:64:1::1",
        source="2001:db8:64:1::100")
    assert "deny.ads." not in (root / "primary").read_text()
    assert "v6.ads." not in (root / "secondary").read_text()
    stats = request(API)
    assert stats["blocked"] >= 2 and stats["forwarded"] >= 2
    # Second source segment, same name, different result. Pre-seed the
    # isolated neighbour only while the temporary alias exists.
    ip = "192.0.2.180"
    change = ["ip", "-n", "stage67-lan", "addr"]
    sp.check_call(change + ["add", ip + "/24", "dev", "peer"])
    try:
        mac = sp.check_output(LAN + ["cat", "/sys/class/net/peer/address"], text=True).strip()
        sp.check_call(["ip", "neigh", "replace", ip, "dev", "enp2s0", "lladdr", mac, "nud", "permanent"])
        answer = sp.check_output(LAN + ["dig", "-b", ip, "@192.0.2.1", "deny.ads.example.test",
                                        "+tries=1", "+time=4", "+short"], text=True)
        assert answer.strip() == "192.0.2.53", answer
        dig("deny.ads.example.test", "REFUSED")
    finally:
        sp.run(["ip", "neigh", "del", ip, "dev", "enp2s0"], check=False)
        sp.check_call(change + ["del", ip + "/24", "dev", "peer"])
    sp.check_call(["systemctl", "restart", "debian-router-resolver"])
    dig("deny.ads.example.test", "REFUSED")
    assert "deny.ads.example.test" not in sp.check_output(
        ["journalctl", "-u", "debian-router-resolver", "-o", "cat"], text=True)
    save(request, base)
    dig("deny.ads.example.test", "192.0.2.53")
    print("PASS 113 two source segments, allow precedence, local, IPv4/IPv6, counters, restart and disable")
