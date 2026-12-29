"""Installed VPN API and worker in an ephemeral, disconnected network.

Run as root under a short-lived service. The relay passes only typed VPN
requests to the installed vpn-worker, never to the host system manager.
Test the production socket, sandbox and systemd separately in the KVM.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import http.cookiejar
import json
import os
import pty
import resource
import secrets
import socket
import socketserver
import sqlite3
import ssl
import subprocess as sp
import sys
import threading
import time
import urllib.error
import urllib.request

from tun_lab import run, ns, spawn
from transparent_lab import AGENT, LAB, WAN, LAN, DIRECT, CLIENT
from wireguard_client_lab import CLIENT6, INSIDE
from wireguard_psk_lab import sandbox, topology, traffic, key_pair, SELECTED, STATE, baseline
import wireguard_lab as server

BASE = Path("/run/vpn-api")
API = Path(AGENT).with_name("router-api")
ORIGIN = "https://127.0.0.1:8081"
HOLD = STATE / "vpn-maintenance"


class Worker(socketserver.StreamRequestHandler):
    def handle(self):
        raw = self.rfile.read(16385)
        if len(raw) > 16384 or json.loads(raw)["operation"] not in ("vpn-control", "vpn-panel"):
            self.wfile.write(b'{"error":"unavailable"}\n')
            return
        proc = sp.run([AGENT, "vpn-worker"], input=raw, capture_output=True, timeout=16)
        assert not proc.returncode and not proc.stderr
        self.wfile.write(proc.stdout)


def start_api(stack):
    assert os.getpid() == 1 and not Path("/run/systemd/private").exists()
    assert run("stat", "-f", "-c", "%T", "/run") == "tmpfs"
    os.chmod("/run", 0o711)
    BASE.mkdir(mode=0o700)
    os.chown(BASE, 65534, 65534)
    relay = stack.enter_context(socketserver.UnixStreamServer("/run/worker.sock", Worker))
    os.chown(relay.server_address, 65534, 65534)
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    stack.callback(relay.shutdown)
    options = dict(cwd=BASE, user=65534, group=65534, extra_groups=[],
                   env=dict(STATE_DIRECTORY=str(BASE), ROUTER_AGENT_SOCKET=relay.server_address,
                            ROUTER_UI_DIR=str(API.with_name("web")), ROUTER_LAN_HTTPS="no",
                            PATH="/usr/sbin:/usr/bin:/sbin:/bin"))
    master, slave = pty.openpty()
    try:
        proc = sp.run([API, "admin-init"], stdin=sp.DEVNULL, stdout=slave,
                      stderr=sp.PIPE, timeout=10, **options)
        assert proc.returncode == 0
        first = os.read(master, 2048).split(b"admin: ")[1].splitlines()[0].decode()
    finally:
        os.close(slave)
        os.close(master)
    log = stack.enter_context(open("/run/api.log", "x+b"))
    proc = sp.Popen([API], stdin=sp.DEVNULL, stdout=log, stderr=log, **options)

    def stop():
        proc.terminate()
        proc.wait(timeout=9)
    stack.callback(stop)
    for _ in range(100):
        assert proc.poll() is None
        try:
            with socket.create_connection(("127.0.0.1", 8081), timeout=.15):
                break
        except OSError:
            time.sleep(.1)
    else:
        raise AssertionError("isolated API failed to listen")
    password = secrets.token_urlsafe(27)
    browser = Session(BASE, [first, password])
    browser.login(first)
    browser.http("PUT", "/api/auth/password", dict(current_password=first, new_password=password), 204)
    return password


class Session:
    def __init__(self, base, hidden):
        self.hidden = hidden
        tls = ssl.create_default_context(cafile=str(base / "tls" / "server.crt"))
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=tls),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def http(self, method, path, body=None, code=200, origin=ORIGIN, binary=False):
        headers = {"Content-Type": "application/json", "Origin": origin}
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(ORIGIN + path, data=data, headers=headers, method=method)
        for _ in range(4):
            try:
                reply = self.client.open(req, timeout=25)
            except urllib.error.HTTPError as error:
                reply = error
            with reply:
                raw = reply.read()
                if reply.status == 429 and reply.headers.get("Retry-After") == "10":
                    time.sleep(6)
                    continue
                assert reply.status in (code if isinstance(code, tuple) else (code,)), (path, code, reply.status)
                if "/vpn/" in path and code in (200, 204):
                    assert reply.headers["Cache-Control"] == "no-store"
                if binary:
                    return raw
                assert all(value.encode() not in raw for value in self.hidden)
                assert b'"private_key"' not in raw and b'"preshared_key"' not in raw
                return json.loads(raw) if raw else None
        raise AssertionError("rate budget exhausted")

    def login(self, password):
        self.http("POST", "/api/auth/login", dict(password=password))
        self.password = password

    def logout(self):
        self.http("DELETE", "/api/auth/session", code=204)
        self.status(401)

    def status(self, code=200):
        return self.http("GET", "/api/vpn/status", code=code)

    def post(self, path, body, code=200, **kw):
        return self.http("POST", "/api/vpn/" + path, body, code, **kw)

    def prepare(self, action, code=200, **fields):
        if "revision" not in fields:
            fields["revision"] = self.status()["revision"]
        return self.post("prepare", dict(action=action, **fields), code)

    def apply(self, receipt, code=200, direct=False):
        form = {k: receipt[k] for k in ("ticket", "action", "revision")}
        form.update(password=self.password, confirm=True)
        if direct:
            form["confirm_direct"] = True
        return self.post("apply", form, code)

    def change(self, action, **fields):
        receipt = self.prepare(action, **fields)
        return self.apply(receipt, direct=fields.get("confirm_direct", False))

    def probe(self, state):
        return self.post("probe", dict(action="client-probe", revision=state["revision"]))["client"]["probe"]


def compare(state):
    assert state["observed_at"] and len(state["revision"]) == 64
    for role, action, interface in [("client", "client-status", "b5wgc"), ("server", "status", "b5wgs")]:
        result = server.call(action)
        assert state[role]["active"] == result["active"] == Path("/sys/class/net", interface).exists()
        assert state[role]["revision"] == result["revision"] and not result["stale"]
        assert state["startup"][role + "_active"] == result["active"]
    assert state["startup"] == json.loads(run(AGENT, "vpn-startup", "status"))
    rules = run("nft", "-s", "list", "ruleset")
    assert ("b5_wireguard_guard" in rules) == (state["client"]["kill_switch"] != "off")
    for flag in ("-4", "-6"):
        client = state["client"]
        dual = bool(client.get("profile", {}).get("tunnel6"))
        if client["active"]:
            assert client["ipv6_policy"] == ("tunnel" if dual else "blocked")
        expected = client["active"] and (flag == "-4" or dual)
        assert ("24160:" in run("ip", flag, "rule")) == expected


def check_clients(stack, a, b, cfg, peer):
    before = baseline()
    state = a.status()
    compare(state)
    assert not (STATE / "vpn").exists() and not (STATE / "vpn-client").exists()
    assert a.status()["revision"] == state["revision"]
    a.post("check", dict(action="client-check", config=cfg), 403, origin="https://invalid.invalid")
    a.post("check", dict(action="client-check", config=cfg + "BadLine\n"), 400)
    a.post("check", dict(action="client-check", config="x"*13000), 400)
    assert a.post("check", dict(action="client-check", config=cfg))["profile"]
    args = dict(config=cfg, selection=SELECTED)
    preview = a.prepare("client-import", **args)
    assert preview["preview"]["profile"]["selected"] == SELECTED
    assert a.status()["revision"] == state["revision"]
    b.apply(preview, 403)
    a.post("cancel", dict(ticket=preview["ticket"]), 204)
    a.apply(preview, 403)
    assert not (STATE / "vpn-client").exists()
    print("PASS check, bounds, Origin, scope, cancel, replay and read isolation")

    x, y = [s.prepare("client-import", **args) for s in (a, b)]
    assert x["revision"] == y["revision"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        def submit(pair):
            s, receipt = pair
            form = {k: receipt[k] for k in ("ticket", "action", "revision")}
            form.update(password=s.password, confirm=True)
            return s.post("apply", form, (200, 409))
        results = list(pool.map(submit, [(a, x), (b, y)]))
    assert sum("revision" in r for r in results) == 1
    assert sum(r.get("error") == "vpn_changed" for r in results) == 1
    a.apply(x, 403)
    b.apply(y, 403)
    assert len(list((STATE / "vpn-client").glob("?"*32))) == 1
    a.prepare("client-import", 409, revision=state["revision"], **args)
    original = a.status()
    compare(original)
    print("PASS concurrent revision, one generation, stale and spent receipts rejected")

    changed = a.change("client-edit", psk_action="keep", selection=dict(SELECTED, mode="fallback"))
    assert changed["client"]["profile"]["selected"]["mode"] == "fallback"
    assert a.change("client-rollback")["client"]["revision"] == original["client"]["revision"]
    key = run("wg", "genpsk")
    a.hidden.append(key)
    assert a.change("client-edit", psk_action="set", preshared_key=key,
                    confirm_secret=True)["client"]["preshared_key_set"]
    peer(key)
    direct = [DIRECT, CLIENT6]
    traffic(direct)
    ns(WAN, "nft", "-f", "-", data="""create table inet observe
add chain inet observe seen { type filter hook prerouting priority -200; policy accept; }
add rule inet observe seen iifname "peer" meta l4proto { tcp, udp } th dport { 53, 9108 } counter
""")
    blocked = a.change("client-protect")
    compare(blocked)
    assert blocked["block_reason"] == "client_protected"
    active = a.change("client-enable")
    compare(active)
    assert active["startup"]["mode"] == "once" and a.probe(active) == "ok"
    traffic(INSIDE)
    auto = a.change("client-auto")
    compare(auto)
    assert auto["startup"]["mode"] == "auto"
    assert a.change("startup-cancel")["startup"]["mode"] == "once"
    peer(run("wg", "genpsk"))
    assert a.probe(a.status()) == "failed"
    traffic(["blocked", "blocked"])
    peer(key)
    for _ in range(5):
        if a.probe(a.status()) == "ok":
            break
        time.sleep(1)
    else:
        raise AssertionError("peer recovery")
    traffic(INSIDE)
    print("PASS selected TCP/UDP IPv4/IPv6, control, PSK, DNS, auto/cancel, failed peer and recovery")

    # Closing admission does not stop the live session or authorize a release.
    pending = a.prepare("client-auto")
    HOLD.touch(mode=0o600)
    assert a.status()["restricted"]
    a.apply(pending, 409)
    stopped = a.change("client-disable")
    compare(stopped)
    assert stopped["client"]["kill_switch"] == "blocked"
    traffic(["blocked", "blocked"])
    a.prepare("client-enable", 403)
    a.prepare("client-unprotect", 403, confirm_direct=True)
    HOLD.unlink()
    a.prepare("client-unprotect", 400)
    ticket = a.prepare("client-unprotect", confirm_direct=True)
    a.apply(ticket, 403)
    assert "counter packets 0 bytes 0" in ns(WAN, "nft", "list", "table", "inet", "observe")
    compare(a.change("client-unprotect", confirm_direct=True))
    traffic(direct)
    assert "counter packets 0 bytes 0" not in ns(WAN, "nft", "list", "table", "inet", "observe")
    assert a.change("client-rollback")["client"]["revision"] == original["client"]["revision"]
    assert a.change("client-rollback")["client"]["revision"] == "initial"
    assert before == baseline()
    print("PASS maintenance closure, stop, explicit release, no direct bypass, rollback and original rules")


def check_server(stack, a, b):
    before = baseline()
    state = a.post("configure", dict(server=server.SERVER, revision="initial"))
    state = a.post("add", dict(revision=state["server"]["revision"], peer=server.ONE))
    revision = state["server"]["revision"]

    def grant(fmt):
        form = dict(name="one", revision=revision, confirm_secret=True)
        authorization = a.post("confirm", dict(form, password=a.password, format=fmt))
        return dict(form, ticket=authorization["ticket"])

    wrong = grant("export")
    b.post("export", wrong, 403)
    expired = grant("qr")
    time.sleep(30.1)
    a.post("qr", expired, 403)
    token = grant("qr")
    assert a.post("qr", token, binary=True).startswith(b"\x89PNG")
    a.post("qr", token, 403)
    token = grant("export")
    data = a.post("export", token, binary=True)
    a.post("export", token, 403)
    a.hidden.append(data.split(b"PrivateKey = ")[1].splitlines()[0].decode())
    server.wire(stack, "test192a", data)
    for proto in ("tcp", "udp"):
        spawn(stack, LAN, sys.executable, "-B", LAB, "echo", CLIENT, proto, "9112")
    first = a.change("enable")
    compare(first)
    server.reconnect("test192a", data)
    server.ping("test192a", CLIENT, True)
    server.ping("test192a", "192.0.2.101", False)
    for proto in ("tcp", "udp"):
        assert ns("test192a", sys.executable, "-B", LAB, "probe", CLIENT, proto,
                  "9112", "10.73.0.2") == "10.73.0.2"
    assert a.status()["server"]["peers"][0]["handshake_unix"] > 0
    auto = a.change("server-auto")
    assert auto["startup"]["mode"] == "auto"
    compare(auto)
    off = a.change("disable")
    compare(off)
    assert off["startup"]["mode"] == "off"
    assert not run("ss", "-H", "-uan", "sport", "=", "51820")
    old = grant("export")
    state = a.post("revoke", dict(revision=revision, name="one"))
    assert not state["server"]["peers"]
    a.post("export", old, 409)
    assert before == baseline()
    print("PASS server, handshake, ACL and TCP/UDP, once/auto/off, QR, expiry, export replay and revoke")


def exercise():
    topology(sandbox())
    with ExitStack() as stack:
        password = start_api(stack)
        peer, cfg, hidden = key_pair(stack)
        hidden.append(password)
        a, b = [Session(BASE, hidden) for _ in range(2)]
        a.status(401)
        a.post("check", {}, 401)
        for browser in (a, b):
            browser.login(password)
        check_clients(stack, a, b, cfg, peer)
        check_server(stack, a, b)
        pending = a.prepare("client-import", config=cfg, selection=SELECTED)
        a.logout()
        a.login(password)
        a.apply(pending, 403)
        a.logout()
        b.logout()
        with sqlite3.connect("file:" + str(BASE / "router.db") + "?mode=ro", uri=True) as db:
            assert db.execute("select count(*) from sessions where expires_at>unixepoch()").fetchone() == (0,)
            assert db.execute("select count(*) from config_audit where object_type='vpn' and action='client-enable' and result='success'").fetchone()[0] > 0
        for path in [Path("/run/api.log"), *BASE.glob("router.db*")]:
            raw = path.read_bytes()
            assert all(value.encode() not in raw for value in hidden)
        print("PASS session revocation, redacted audit, DB and log, no active sessions")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["--child"]:
        exercise()
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-B", "-u", __file__, "--child"],
               timeout=300, check=True)
