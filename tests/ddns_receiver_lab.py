#!/usr/bin/env python3
"""Synthetic DDNS receiver and client. Run only inside a fresh PrivateNetwork unit."""
import base64
import contextlib
import http.server
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
import urllib.parse

CLIENT = "192.0.2.1"
SERVER = "192.0.2.22"
OFFLINE = "192.0.2.23"
ORIGINAL = "192.0.2.77"
NAME = "probe.example.test"
BINARY = "/opt/debian-router-b5-2840/current/router-ddns"


def run(*args):
    return sp.check_output(args, text=True, stderr=sp.DEVNULL).strip()


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def isolated():
    require(os.geteuid() == 0, "root peer required in the disposable unit")
    require(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"), "private network required")
    require(not run("ip", "route", "show", "default"), "unexpected default route")
    require(not run("ip", "-6", "route", "show", "default"), "unexpected IPv6 route")


def wait_for(check, seconds=8):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if check():
            return
        time.sleep(0.1)
    raise RuntimeError("test condition timed out")


@contextlib.contextmanager
def process(args, **options):
    child = sp.Popen(args, **options)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(5)
            except sp.TimeoutExpired:
                child.kill()
                child.wait()


def certificate(root):
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=ddns.example.test", "-addext", "subjectAltName=IP:" + SERVER,
        "-keyout", root / "key.pem", "-out", root / "cert.pem")
    (root / "cert.pem").chmod(0o644)


def receiver(root):
    isolated()
    devices = {name for _, name in socket.if_nameindex()}
    if devices == {"lo"}:
        (root / "ready").touch()
        wait_for(lambda: "ui22peer" in {n for _, n in socket.if_nameindex()})
        run("ip", "link", "set", "ui22peer", "up")
        for addr in [SERVER, OFFLINE]:
            run("ip", "address", "add", addr + "/24", "dev", "ui22peer")
    else:
        require(run("systemd-detect-virt") == "kvm" and socket.gethostname() == "b5-step96"
                and devices == {"lo", "enp0s3", "enp0s5"}, "guest peer only")
    isolated()
    hosts = root / "records"
    hosts.write_text(ORIGINAL + " " + NAME + "\n")
    token = base64.b64encode(b"fixture:" + (root / "value").read_bytes()).decode()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            request = urllib.parse.urlsplit(self.path)
            fields = urllib.parse.parse_qs(request.query)
            if (request.path != "/nic/update" or self.client_address[0] != CLIENT or
                    fields.get("myip") != [CLIENT] or self.headers.get("Authorization") != "Basic " + token):
                self.send_error(403)
                return
            if fields.get("hostname") == [NAME]:
                answer = "good " + CLIENT
                hosts.write_text(CLIENT + " " + NAME + "\n")
                dns.send_signal(signal.SIGHUP)
                result = "accepted"
            elif fields.get("hostname") == ["denied.example.test"]:
                answer, result = "nohost", "rejected"
            else:
                self.send_error(400)
                return
            with (root / "counts").open("a") as out:
                print(result, file=out)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(answer.encode())

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    with process(["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv",
                  "--no-hosts", "--bind-interfaces", "--listen-address=" + SERVER,
                  "--local=/example.test/", "--user=root", "--group=root",
                  "--pid-file=" + str(root / "dns.pid"), "--addn-hosts=" + str(hosts)],
                 stdout=sp.DEVNULL, stderr=sp.DEVNULL) as dns, \
            http.server.HTTPServer((SERVER, 443), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.timeout = 0.1
        (root / "listening").touch()
        while not (root / "finish").exists():
            server.handle_request()
            if (root / "restore").exists():
                hosts.write_text(ORIGINAL + " " + NAME + "\n")
                dns.send_signal(signal.SIGHUP)
                (root / "restore").unlink()


def query():
    return run("dig", "@" + SERVER, "+short", "+tries=1", "+time=1", NAME)


def check_client(root):
    private = root / "client"
    private.mkdir(mode=0o700)
    os.chown(private, 65534, 65534)
    channel = private / "control.sock"
    env = {"RUNTIME_DIRECTORY": str(private), "STATE_DIRECTORY": str(private),
           "SSL_CERT_FILE": str(root / "cert.pem"), "SSL_CERT_DIR": str(private / "unused")}

    def exchange(change=None):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(8)
            sock.connect(str(channel))
            sock.sendall(json.dumps(change).encode())
            sock.shutdown(socket.SHUT_WR)
            with sock.makefile("rb") as stream:
                raw = stream.read(16385)
            require(len(raw) <= 16384 and (root / "value").read_bytes() not in raw, "unsafe response")
            return json.loads(raw)

    def update(profile, credentials=False, delete=False):
        data = {"profile": profile, "revision": exchange()["revision"], "delete": delete}
        if credentials:
            data["credentials"] = {"username": "fixture", "password": (root / "value").read_text()}
        return exchange(data)

    with process([BINARY], env=env, user=65534, group=65534, extra_groups=[], stderr=sp.DEVNULL):
        wait_for(channel.exists)
        require(exchange()["rows"] == [] and query() == ORIGINAL, "dirty test state")
        for key, record, host, expected in [
            ("valid", NAME, SERVER, "updated"),
            ("denied", "denied.example.test", SERVER, "provider_rejected"),
            ("offline", "offline.example.test", OFFLINE, "provider_transport_error"),
        ]:
            item = dict(id=key, type="A", record=record, provider="dual", device="ui22client",
                        interface="ui22client", enabled=True, interval_seconds=60,
                        endpoint="https://" + host + "/nic/update")
            require(update(item).get("error") == "credentials_required", "empty credentials")
            require(not update(item, credentials=True).get("error"), "save")
            def result():
                status = next(x["status"] for x in exchange()["rows"] if x["id"] == key)
                return status.get("error", status["result"])
            wait_for(lambda: result() == expected)
            if key == "valid":
                wait_for(lambda: query() == CLIENT)
                item["interval_seconds"] = 120
                require(not update(item).get("error"), "keep existing account")
                wait_for(lambda: result() in ("updated", "unchanged"))
            require(all(p.stat().st_mode & 0o777 == 0o600 for p in private.glob("secret-*")), "file mode")
            require(not update({"id": key}, delete=True).get("error"), "remove")
        require(exchange()["rows"] == [] and not list(private.glob("secret-*")), "test data remain")
        require((root / "counts").read_text().splitlines() == ["accepted", "rejected"], "recipient count")
        require(query() == CLIENT, "removal affected provider")
        (root / "restore").touch()
        wait_for(lambda: query() == ORIGINAL)
        print("PASS isolated DDNS TLS, accepted, rejected, offline, credential reuse, DNS restored")


def main():
    isolated()
    require(sys.flags.no_user_site and sys.flags.isolated, "use python3 -I")
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "--receive":
        root = Path(sys.argv[2])
        require(root.is_absolute() and root.is_dir() and root.stat().st_uid == 0, "test directory")
        receiver(root)
        return
    require(len(sys.argv) == 1 and socket.if_nameindex() == [(1, "lo")], "fresh network required")
    require(not Path("/etc/debian-router-b5-2840/ddns.json").exists(), "manual configuration")
    with tempfile.TemporaryDirectory(prefix="ui22-", dir="/tmp") as name:
        root = Path(name)
        root.chmod(0o711)
        certificate(root)
        (root / "value").write_text(secrets.token_hex(18))
        with process(["unshare", "--net", sys.executable, "-BI", __file__, "--receive", name]) as child:
            wait_for((root / "ready").exists)
            run("ip", "link", "add", "ui22client", "type", "veth", "peer", "name", "ui22peer")
            run("ip", "link", "set", "ui22peer", "netns", str(child.pid))
            run("ip", "address", "add", CLIENT + "/24", "dev", "ui22client")
            run("ip", "link", "set", "ui22client", "up")
            wait_for((root / "listening").exists)
            wait_for(lambda: (root / "dns.pid").exists())
            check_client(root)
            (root / "finish").touch()
            require(child.wait(5) == 0, "receiver exit")


if __name__ == "__main__":
    main()
