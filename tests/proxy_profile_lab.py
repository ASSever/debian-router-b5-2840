"""Disposable Debian guests only. Run the observer in the isolated WAN namespace."""
import json
import os
from pathlib import Path
import secrets
import re
import signal
import socket
import socketserver
import subprocess as sp
import sys
import time
import uuid

BOX = "/opt/debian-router-b5-2840/sing-box/1.14.4/sing-box"
LAB = Path("/run/ui-proxy-check")
OVERRIDE = Path("/run/systemd/system/debian-router-sing-box.service.d")
SERVICE = "ui-proxy-check"
TARGET = "100.76.10.1"
DIRECT = "100.76.10.100"
VIA = "100.76.10.101"
PORT = 19039


def run(*args):
    return sp.check_output(args, text=True, stderr=sp.DEVNULL).strip()


class Observation(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        if self.request.recv(5) == b"check" and self.client_address[0] in (DIRECT, VIA):
            self.request.sendall(self.client_address[0].encode("ascii"))


class Observer(socketserver.TCPServer):
    allow_reuse_address = True


def observe():
    assert "peer" in run("ip", "-br", "link")
    assert not run("ip", "route", "show", "default")
    with Observer((TARGET, PORT), Observation) as observer:
        observer.serve_forever()


def stall_probe(port):
    # Hold only the disposable worker connected to this fixture, not the
    # installed proxy. Its parent owns a 16 s deadline and kills it on expiry.
    owner = run("systemctl", "show", "-P", "MainPID", "debian-router-api")
    assert int(owner) > 1
    sockets = run("ss", "-Htnp6", "sport", "=", f":{port}", "and", "dport", "=", ":24039")
    matches = re.findall(r'"sing-box",pid=(\d+),', sockets)
    assert len(matches) == 1
    pid = int(matches[0])
    fd = os.pidfd_open(pid)
    try:
        proc = Path("/proc") / str(pid)
        assert proc.joinpath("exe").resolve() == Path(BOX)
        assert re.search(r"^PPid:\s+" + owner + r"$", (proc / "status").read_text(), re.M)
        assert (proc / "cmdline").read_bytes().split(b"\0")[1:4] == [b"run", b"-c", b"/dev/stdin"]
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        try:
            for _ in range(220):
                if not proc.exists():
                    (LAB / "expired").touch()
                    return
                time.sleep(.1)
            raise AssertionError("probe exceeded deadline")
        finally:
            try:
                signal.pidfd_send_signal(fd, signal.SIGCONT)
            except ProcessLookupError:
                pass
    finally:
        os.close(fd)


def pause():
    # A real TCP connection that never completes TLS, confined to guest loopback.
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.bind(((LAB / "idle").read_text(), 24039))
        listener.listen()
        while True:
            conn, client = listener.accept()
            with conn:
                conn.settimeout(35)
                assert conn.recv(1)
                stall_probe(client[1])


def prepare():
    assert DIRECT in run("ip", "-br", "addr", "show", "dev", "enp1s0")
    assert VIA not in run("ip", "-br", "addr")
    assert not OVERRIDE.exists() and not LAB.exists()
    LAB.mkdir()
    key, cert = LAB / "key", LAB / "cert"
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
        "-keyout", key, "-out", cert, "-subj", "/CN=proxy.lab.test",
        "-addext", "subjectAltName=DNS:proxy.lab.test")
    secret = secrets.token_urlsafe(32)
    server = dict(log=dict(disabled=True),
                  inbounds=[dict(type="hysteria2", listen="127.0.0.1", listen_port=24197,
                                 users=[dict(name="fixture", password=secret)],
                                 tls=dict(enabled=True, certificate_path=str(cert), key_path=str(key)))],
                  outbounds=[dict(type="direct", inet4_bind_address=VIA)])
    (LAB / "server").write_text(json.dumps(server))
    (LAB / "source").write_text(f"hysteria2://{secret}@127.0.0.1:24197/?sni=proxy.lab.test")
    run(BOX, "check", "-c", LAB / "server")
    # Only the disposable proxy process trusts this lab certificate.
    OVERRIDE.mkdir(mode=0o755)
    (OVERRIDE / "lab.conf").write_text("[Service]\nEnvironment=SSL_CERT_FILE=/run/ui-proxy-check/cert\n")
    cert.chmod(0o644)
    LAB.chmod(0o711)
    # No IPv6 gateway. Use a random unicast /128 exclusively on lo to
    # exercise the production probe deadline without an external target.
    assert not run("ip", "-6", "route", "show", "default")
    address = "3a39:" + ":".join(secrets.token_hex(2) for _ in range(7))
    run("ip", "-6", "addr", "add", address + "/128", "dev", "lo", "nodad")
    assert "dev lo" in run("ip", "-6", "route", "get", address)
    (LAB / "idle").write_text(address)
    (LAB / "timeout").write_text(f"vless://{uuid.uuid4()}@[{address}]:24039?security=tls&sni=idle.test")
    run("systemctl", "daemon-reload")
    run("systemd-run", "--quiet", "--unit=" + SERVICE + "-idle", "-p", "RuntimeMaxSec=900",
        sys.executable, "-B", str(Path(__file__).resolve()), "pause")
    run("ip", "addr", "add", VIA + "/32", "dev", "enp1s0")
    run("systemd-run", "--quiet", "--unit=" + SERVICE, "-p", "LimitCORE=0", "-p", "RuntimeMaxSec=900",
        BOX, "run", "-c", LAB / "server")
    time.sleep(1)
    assert run("systemctl", "is-active", SERVICE) == "active"
    assert run("systemctl", "is-active", SERVICE + "-idle") == "active"
    print("PASS private test server")


def path(source):
    with socket.create_connection(("127.0.0.1", 11080), timeout=6, source_address=(source, 0)) as sock:
        target = f"{TARGET}:{PORT}"
        sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
        reader = sock.makefile("rb")
        assert b" 200 " in reader.readline()
        for _ in range(32):
            if reader.readline() == b"\r\n":
                break
        else:
            raise AssertionError("reply")
        sock.sendall(b"check")
        return reader.read().decode("ascii")


def check(action):
    assert action in ("initial", "selected", "restored")
    for _ in range(3):
        assert path("127.0.0.2") == DIRECT, "control"
        assert path("127.0.0.1") == (VIA if action == "selected" else DIRECT), "selection"
    print("PASS observer", action, "selected and control")


def cleanup():
    check("restored")
    assert LAB.resolve() == LAB and OVERRIDE.resolve() == OVERRIDE
    assert (OVERRIDE / "lab.conf").read_text().endswith("SSL_CERT_FILE=/run/ui-proxy-check/cert\n")
    run("systemctl", "stop", SERVICE)
    (OVERRIDE / "lab.conf").unlink()
    OVERRIDE.rmdir()
    run("systemctl", "daemon-reload")
    run("systemctl", "restart", "debian-router-sing-box")
    run("ip", "addr", "del", VIA + "/32", "dev", "enp1s0")
    run("systemctl", "stop", SERVICE + "-idle")
    run("ip", "-6", "addr", "del", (LAB / "idle").read_text() + "/128", "dev", "lo")
    for name in ("source", "server", "cert", "key", "idle", "timeout"):
        (LAB / name).unlink()
    (LAB / "expired").unlink(missing_ok=True)
    LAB.rmdir()
    check("restored")
    print("PASS cleanup")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0 and socket.gethostname() == "b5-step96"
    assert run("systemd-detect-virt") == "kvm"
    os.umask(0o077)
    action = sys.argv[1]
    if action == "observe":
        observe()
    elif action == "pause":
        pause()
    elif action == "prepare":
        prepare()
    elif action == "cleanup":
        cleanup()
    else:
        check(action)
