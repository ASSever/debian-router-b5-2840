#!/usr/bin/env python3
"""Synthetic MQTT broker and client. Run only inside a fresh PrivateNetwork unit."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time

CLIENT = "192.0.2.1"
SERVER = "192.0.2.23"
PREFIX = "test/b5-ui23"
ID = "ui23-sample"
BINARY = "/opt/debian-router-b5-2840/current/router-mqtt"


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
        "-subj", "/CN=mqtt.example.test", "-addext", "subjectAltName=IP:" + SERVER,
        "-keyout", root / "key.pem", "-out", root / "cert.pem")
    (root / "cert.pem").chmod(0o644)


def receiver(root):
    isolated()
    devices = {name for _, name in socket.if_nameindex()}
    if devices == {"lo"}:
        (root / "ready").touch()
        wait_for(lambda: "ui23peer" in {n for _, n in socket.if_nameindex()})
        run("ip", "link", "set", "ui23peer", "up")
        run("ip", "address", "add", SERVER + "/24", "dev", "ui23peer")
    else:
        require(run("systemd-detect-virt") == "kvm" and socket.gethostname() == "b5-step96"
                and devices == {"lo", "enp0s3", "enp0s5"}, "guest peer only")
    isolated()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    secret = (root / "value").read_bytes()
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((SERVER, 8883))
        server.listen(4)
        server.settimeout(0.25)
        (root / "listening").touch()
        while not (root / "finish").exists():
            try:
                raw, peer = server.accept()
            except TimeoutError:
                continue
            with raw:
                require(peer[0] == CLIENT, "unexpected peer")
                raw.settimeout(10)
                with tls.wrap_socket(raw, server_side=True) as conn:
                    handle(conn, root, secret)


def packet(stream):
    head = stream.read(1)
    if not head:
        return None, b""
    length = 0
    for shift in range(0, 28, 7):
        size = stream.read(1)[0]
        length |= (size & 127) << shift
        if not size & 128:
            require(length <= 16384, "packet limit")
            data = stream.read(length)
            require(len(data) == length, "short packet")
            return head[0], data
    raise RuntimeError("invalid length")


def field(data):
    size = int.from_bytes(data[:2], "big")
    require(len(data) >= size + 2, "short field")
    return data[2:2 + size], data[2 + size:]


def handle(conn, root, secret):
    def event(key):
        with (root / "counts").open("a") as out:
            print(key, file=out)

    with conn.makefile("rb") as stream:
        kind, data = packet(stream)
        require(kind == 16 and data[:7] == b"\x00\x04MQTT\x04", "expected MQTT 3.1.1")
        flags = data[7]
        client, data = field(data[10:])
        probe = client.startswith(b"check-")
        if probe:
            require(flags == 0xc2, "probe must not have a will")
        else:
            require(client == ID.encode() and flags == 0xee, "invalid client or flags")
            will, data = field(data)
            offline, data = field(data)
            require(will == (PREFIX + "/availability").encode() and offline == b"offline", "will")
        user, data = field(data)
        value, data = field(data)
        require(not data and user == b"fixture", "unexpected authentication")
        if value != secret:
            event("denied")
            conn.sendall(b"\x20\x02\x00\x05")
            return
        event("test" if probe else "connected")
        conn.sendall(b"\x20\x02\x00\x00")
        entities = set()
        statuses = 0
        while True:
            kind, data = packet(stream)
            if kind in (None, 224):
                return
            require(not probe and kind == 0x33, "unexpected publication or QoS")
            topic, data = field(data)
            name = topic.decode()
            token, content = data[:2], data[2:]
            require(len(token) == 2 and secret not in content, "unsafe payload")
            if name == PREFIX + "/status":
                require(len(entities) == 5 and json.loads(content)["sampled_at"], "status")
                statuses += 1
                event("status")
            elif name == PREFIX + "/availability":
                require(statuses and content in (b"online", b"offline"), "availability")
                event(content.decode())
            else:
                item = json.loads(content)
                sensor = name.split("/")[-2]
                component = "binary_sensor" if sensor in ("lan_link", "wan_link") else "sensor"
                require(sensor in {"lan_link", "wan_link", "uptime", "ram_used", "cpu_temperature"}
                        and sensor not in entities, "duplicate or unknown sensor")
                device = "debian-router-" + ID
                require(name == f"homeassistant/{component}/{device}/{sensor}/config"
                        and item["unique_id"] == device + "_" + sensor
                        and item["state_topic"] == PREFIX + "/status"
                        and item["availability_topic"] == PREFIX + "/availability", "Discovery")
                entities.add(sensor)
                event("discovery")
            conn.sendall(b"\x40\x02" + token)
            # Drop the first publishing session only after both acknowledgements.
            if content == b"online" and not (root / "dropped").exists():
                time.sleep(0.4)
                (root / "dropped").touch()
                event("disconnect")
                return


def check_client(root):
    private = root / "client"
    private.mkdir(mode=0o700)
    os.chown(private, 65534, 65534)
    channel = private / "control.sock"
    env = {"RUNTIME_DIRECTORY": str(private), "STATE_DIRECTORY": str(private)}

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

    settings = dict(broker="mqtts://" + SERVER + ":8883", enabled=True, client_id=ID,
                    topic_prefix=PREFIX, home_assistant_discovery=True, interval_seconds=5,
                    plain_lan=False, ca=(root / "cert.pem").read_text())
    token = (root / "value").read_text()
    counts = root / "counts"

    def update(test, password=None):
        data = {"settings": settings, "revision": exchange()["revision"], "test": test}
        if password is not None:
            data["credentials"] = {"username": "fixture", "password": password}
        return exchange(data)

    with process([BINARY], env=env, user=65534, group=65534, extra_groups=[], stderr=sp.DEVNULL):
        wait_for(channel.exists)
        initial = exchange()
        require(not initial["configured"] and not initial["settings"]["enabled"], "dirty test state")
        require(update(True, token + "-invalid").get("error") == "mqtt_test_failed", "login refusal")
        require(update(True, token)["tested"] and initial == exchange(), "test changed profile")
        require(counts.read_text().splitlines() == ["denied", "test"], "unexpected publication")
        require(update(False, token)["configured"], "save")
        wait_for(lambda: exchange()["state"] == "disconnected")
        wait_for(lambda: exchange()["state"] == "online" and counts.read_text().count("online") == 2)
        require(exchange().get("published"), "missing acknowledgement")
        require(len(list(private.glob("secret-*"))) == 1, "credential file")
        require(all(p.stat().st_mode & 0o777 == 0o600 for p in private.glob("secret-*")), "file mode")
        settings["enabled"] = False
        require(update(False)["state"] == "disabled", "stop")
        wait_for(lambda: counts.read_text().endswith("offline\n"))
        events = counts.read_text().splitlines()
        require(events.count("connected") == 2 and events.count("status") >= 2
                and events.count("discovery") == 10 and events.count("test") == 2
                and events.count("disconnect") == 1, "reconnect")
        print("PASS isolated MQTT TLS, denied, no probe publication, status, five sensors, reconnect, offline")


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
    require(not Path("/etc/debian-router-b5-2840/mqtt.json").exists(), "manual configuration")
    with tempfile.TemporaryDirectory(prefix="ui23-", dir="/tmp") as name:
        root = Path(name)
        root.chmod(0o711)
        certificate(root)
        (root / "value").write_text(secrets.token_hex(18))
        with process(["unshare", "--net", sys.executable, "-BI", __file__, "--receive", name]) as child:
            wait_for((root / "ready").exists)
            run("ip", "link", "add", "ui23client", "type", "veth", "peer", "name", "ui23peer")
            run("ip", "link", "set", "ui23peer", "netns", str(child.pid))
            run("ip", "address", "add", CLIENT + "/24", "dev", "ui23client")
            run("ip", "link", "set", "ui23client", "up")
            wait_for((root / "listening").exists)
            check_client(root)
            (root / "finish").touch()
            require(child.wait(5) == 0, "receiver exit")


if __name__ == "__main__":
    main()
