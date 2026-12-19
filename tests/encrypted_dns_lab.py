"""Temporary CA, strict SNI endpoints and packet evidence for the KVM."""
import datetime as dt
import http.server
from pathlib import Path
import signal
import socketserver
import ssl
import subprocess as sp
import sys
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as enc
from cryptography.hazmat.primitives.asymmetric import ec
import dns.message
import dns.rrset

from resolver_lab import API, PRIMARY, SECONDARY, WAN, dig, guard, health, save

HOST = "dns.example.test"


def certificates(root):
    now = dt.datetime.now(dt.timezone.utc)

    def issue(name, issuer=None, expired=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
                   .issuer_name(issuer[0].subject if issuer else subject)
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - dt.timedelta(days=2))
                   .not_valid_after(now + dt.timedelta(days=-1 if expired else 1))
                   .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key

    ca = issue("Disposable DNS lab")
    for mode, signer in [("valid", ca), ("expired", ca), ("unknown", issue("Untrusted DNS lab"))]:
        cert, key = issue(HOST, signer, mode == "expired")
        (root / mode).write_bytes(cert.public_bytes(enc.Encoding.PEM) +
                                  key.private_bytes(enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption()))
    return ca[0].public_bytes(enc.Encoding.PEM)


def endpoints(root):
    contexts = {}
    for mode in ("valid", "expired", "unknown"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(root / mode)
        contexts[mode] = ctx

    def choose(sock, sni, context):
        assert sni in [HOST, "wrong.example.test"]
        sock.context = contexts[(root / "mode").read_text()]

    contexts["valid"].set_servername_callback(choose)

    def respond(wire):
        q = dns.message.from_wire(wire)
        name = q.question[0].name.to_text()
        with (root / "secure-log").open("a") as out:
            print(name, file=out)
        if name.startswith("slow."):
            time.sleep(3)
            return name, b""
        reply = dns.message.make_response(q)
        reply.answer.append(dns.rrset.from_text(name, 30, "IN", "A", "192.0.2.111"))
        return name, reply.to_wire()

    class TLS(socketserver.StreamRequestHandler):
        def handle(self):
            _, reply = respond(self.rfile.read(int.from_bytes(self.rfile.read(2))))
            if reply:
                self.wfile.write(len(reply).to_bytes(2) + reply)

    class HTTPS(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def parse_request(self):
            if not super().parse_request():
                return False
            if self.path != "/dns-query":
                (root / "redirect-followed").touch()
                self.send_error(403)
                return False
            return True

        def do_POST(self):
            assert self.path == "/dns-query" and self.headers["Host"] == HOST
            assert self.headers["Content-Type"] == "application/dns-message"
            name, reply = respond(self.rfile.read(int(self.headers["Content-Length"])))
            if not reply:
                return
            if name.startswith("redirect."):
                self.send_response(307)
                self.send_header("Location", "https://" + HOST + "/redirect-target")
            else:
                self.send_response(200)
            self.send_header("Content-Type", "text/plain" if name.startswith("mime.") else "application/dns-message")
            self.send_header("Content-Length", str(70000 if name.startswith("large.") else len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    for port, handler in [(853, TLS), (443, HTTPS)]:
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        server = socketserver.ThreadingTCPServer((PRIMARY, port), handler)
        server.socket = contexts["valid"].wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    (root / "ready").touch()
    time.sleep(600)


def capture(root, phase):
    path = root / (phase + ".pcap")
    proc = sp.Popen(WAN + ["tcpdump", "-n", "-U", "-i", "peer", "-w", str(path),
                           "dst port 53 or dst port 853 or dst port 443"], stderr=sp.PIPE)
    assert b"listening" in proc.stderr.readline()
    return proc, path


def packets(pair):
    proc, path = pair
    time.sleep(.5)
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=5) == 0
    assert b"0 packets dropped by kernel" in proc.stderr.read()
    counts = []
    for port in ("53", "853", "443"):
        lines = sp.check_output(["tcpdump", "-nnr", str(path), "dst port " + port],
                                text=True, stderr=sp.DEVNULL).splitlines()
        if port == "53":
            # The stock update check also runs with the LAN worker stopped.
            background = [line for line in lines if " > 100.76.10.1.53: " in line
                          and (" A? github.com. (" in line or " AAAA? github.com. (" in line)]
            print("Observed independent VM update lookups", len(background))
            lines = [line for line in lines if line not in background]
        counts.append(len(lines))
    return counts


def check(request, profile, root):
    guard()
    trusted = Path("/usr/local/share/ca-certificates/b5-dns-disposable.crt")
    assert not trusted.exists()
    mode = root / "mode"
    mode.write_text("valid")
    ca = certificates(root)
    server = sp.Popen(WAN + ["python3", __file__, str(root)])
    active = None
    try:
        trusted.write_bytes(ca)
        sp.check_call(["update-ca-certificates"], stdout=sp.DEVNULL)
        assert (root / "ready").exists()
        active = capture(root, "strict")
        for protocol in ("dot", "doh"):
            settings = dict(transport=protocol, hostname=HOST, fallback="closed")
            cfg = dict(profile, resolver=settings, backup="")
            save(request, dict(cfg, resolver=dict(settings, hostname="https://invalid.test")), 400)
            save(request, dict(cfg, resolver=dict(settings, hostname="wrong.example.test")))
            dig("wrong." + protocol + ".test", "SERVFAIL")
            save(request, cfg)
            dig("host.home.arpa", "192.0.2.11")
            dig("secure." + protocol + ".test", "192.0.2.111")
            health(request, "primary")
            for bad in ("unknown", "expired"):
                mode.write_text(bad)
                dig(bad + "." + protocol + ".test", "SERVFAIL")
                health(request, "failed")
            mode.write_text("valid")
            dig("slow." + protocol + ".test", "SERVFAIL")
            dig("again." + protocol + ".test", "192.0.2.111")
            if protocol == "doh":
                for fail in ("redirect", "mime", "large"):
                    dig(fail + ".doh.test", "SERVFAIL")
        sent = (root / "secure-log").read_text()
        assert "home.arpa" not in sent and "redirect.doh.test" in sent
        assert not (root / "redirect-followed").exists()
        assert not any(bad in sent for bad in ["unknown.", "expired.", "wrong."])
        plain, dot, doh = packets(active)
        active = None
        assert not plain and dot and doh, (plain, dot, doh)
        print("PASS 111 verified DoT/DoH, bad CA, expiry, SNI, timeout, recovery, redirect, MIME, size. WAN 53/853/443", plain, dot, doh)
        mode.write_text("expired")
        active = capture(root, "allowed")
        save(request, dict(profile, resolver=dict(settings, fallback="plaintext")))
        dig("allowed.doh.test", "192.0.2.54")
        health(request, "secondary")
        counts = packets(active)
        active = None
        assert counts[0] and counts[2] and 'allowed.doh.test' in (root / 'secondary').read_text()
        print("PASS 111 explicit plaintext fallback positive control", counts)
    finally:
        if active and active[0].poll() is None:
            active[0].terminate()
            active[0].wait(timeout=5)
        server.terminate()
        server.wait(timeout=5)
        trusted.unlink(missing_ok=True)
        sp.check_call(["update-ca-certificates", "--fresh"], stdout=sp.DEVNULL)


if __name__ == "__main__":
    guard()
    endpoints(Path(sys.argv[1]))
