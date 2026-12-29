"""Cross-check a single decision table on the disposable Debian 13 two-segment KVM."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

from dual_lab import CLIENT6, TARGETS6, VIA6
import paths_lab
from regression_lab import authenticated, guard
import transparent_lab as t
from tun_lab import BOX, ns, run
import wireguard_client_lab as wg
import zapret_lab as z

API = "/api/network/path/simulate"
SERVICE = "debian-router-sing-box"


def profile(name, kind, engine=None, ready=True):
    item = dict(id=name, kind=kind, ready=ready, ipv6=True)
    if engine:
        item["engine"] = engine
    return item


def rule(rank, target, zone="lan", **match):
    item = dict(id=f"rule-{rank}", priority=rank, profile=target, zone=zone,
                source="*", destination="*", protocol="any")
    return dict(item, **match)


def snapshot(mac):
    return dict(packet=dict(zone="lan", source=t.CLIENT, mac=mac, destination=t.TARGETS[0],
                            protocol="tcp", port=9012),
                local=["192.0.2.1"], routes=[], guards=[], occupied=[], forwarding=True,
                profiles=[profile("wan", "direct")], rules=[rule(100, "wan")])


class Matrix:
    def __init__(self):
        self.api = authenticated()
        self.count = 0

    def compare(self, case, path, reason="selected", valid=True):
        response = self.api(API, 200, "POST", case)
        agent = json.loads(run(t.AGENT, "path-simulate", data=json.dumps(case)))
        assert agent == response
        assert (agent["path"], agent["reason"], agent["valid"]) == (path, reason, valid), agent
        if valid:
            assert len(agent["candidates"]) == len(case["rules"])
            assert all(x["reason"] for x in agent["candidates"])
        self.count += 1
        return agent

    def reject(self, case, reason):
        self.compare(case, "block", reason, False)


def negative(matrix, mac):
    case = snapshot(mac)
    case["profiles"].append(profile("vpn", "wireguard", "wireguard"))
    case["guards"] = [dict(mac=mac, addresses=[t.CLIENT], profile="vpn")]
    matrix.compare(case, "block", "protected_client")
    case["rules"].append(rule(1, "vpn", mac=mac))
    matrix.compare(case, "wireguard")
    case["profiles"][1]["ready"] = False
    d = matrix.compare(case, "block", "executor_down")
    assert d["candidates"][-1]["reason"] == "protected_client"
    for claim, reason in [
        ([dict(owner="x", table=55), dict(owner="y", table=55)], "table_collision"),
        ([dict(owner="x", priority=24160)], "priority_collision"),
        ([dict(owner="x", priority=24161)], "priority_collision"),
        ([dict(owner="x", hook="global-zapret")], "unsupported_hook"),
        ([dict(owner="x", device="b5wgc")], "device_collision"),
        ([dict(owner="x", mask=0x04000000)], "mark_collision"),
    ]:
        matrix.reject(dict(case, occupied=claim), reason)
    matrix.reject(dict(case, rules=case["rules"] + [dict(rule(1, "wan"), id="same")]),
                  "ambiguous_priority")
    matrix.reject(dict(case, profiles=case["profiles"][:1]), "missing_profile")
    matrix.reject(dict(case, profiles=case["profiles"] + [profile("lab", "proxy", "tun")]),
                  "incompatible_engines")
    aliases = [dict(profile(x, "alias", ready=False), ipv6=False, ref=y) for x, y in [("a", "b"), ("b", "a")]]
    matrix.reject(dict(case, profiles=case["profiles"] + aliases), "cycle")
    case["profiles"].append(profile("stop", "block", ready=False))
    case["rules"].append(rule(200, "stop", destination=t.TARGETS[0]))
    matrix.compare(case, "block", "deny")
    case["packet"]["destination"] = case["local"][0]
    matrix.compare(case, "local", "local_delivery")
    case["packet"].pop("mac")
    case["packet"]["zone"] = "wan"
    matrix.compare(case, "block", "wan_excluded")
    assert matrix.api(API, 400, "POST", dict(case, unknown=True))["error"] == "invalid_snapshot"
    print("PASS conflicts, references, protection, deny, management and WAN")


def fixture(stack):
    # A disposable group generation only on the pristine KVM. Never replace
    # a configured subscription. Bind the synthetic server to loopback.
    root = Path("/var/lib/debian-router-agent/proxy-routing")
    active = root / "active"
    assert os.readlink(active) == "initial"
    initial = (active / "config.json").read_bytes()
    cfg = json.loads(initial)
    assert [o["type"] for o in cfg["outbounds"]] == ["direct"]
    temp = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/run")))
    key, cert = temp / "key", temp / "cert"
    sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=proxy.lab.test", "-addext",
            "subjectAltName=DNS:proxy.lab.test"], check=True, stderr=sp.DEVNULL)
    secret = secrets.token_urlsafe(32)
    server = dict(log=dict(disabled=True),
                  inbounds=[dict(type="hysteria2", listen="127.0.0.1", listen_port=24194,
                                 users=[dict(name="fixture", password=secret)],
                                 tls=dict(enabled=True, certificate_path=str(cert), key_path=str(key)))],
                  outbounds=[dict(type="direct", inet4_bind_address=t.VIA, inet6_bind_address=VIA6)])
    server_file = temp / "server.json"
    server_file.write_text(json.dumps(server))
    proc = sp.Popen([BOX, "run", "-c", server_file], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    stack.callback(proc.wait, 6)
    stack.callback(proc.terminate)
    time.sleep(.5)
    assert proc.poll() is None
    cfg["outbounds"] += [dict(type="hysteria2", tag="local-peer", server="127.0.0.1",
                              server_port=24194, password=secret,
                              tls=dict(enabled=True, server_name="proxy.lab.test",
                                       certificate=[cert.read_text()])),
                         dict(type="selector", tag="group-lab", outbounds=["local-peer"],
                              default="local-peer")]
    cfg["route"] = dict(final="group-lab")
    generation = root / "generation-194"
    generation.mkdir(mode=0o700)
    stack.callback(generation.rmdir)
    config = generation / "config.json"
    config.write_text(json.dumps(cfg))
    stack.callback(config.unlink)
    assert sp.run([BOX, "check", "-c", config], capture_output=True).returncode == 0

    def switch(name):
        link = root / "switch-194"
        link.symlink_to(name)
        link.replace(active)
        run("systemctl", "restart", SERVICE)

    def restore():
        assert os.readlink(active) == generation.name
        switch("initial")
        assert (active / "config.json").read_bytes() == initial

    stack.callback(restore)
    switch(generation.name)


def explicit(target):
    def exact(sock, count):
        data = sock.recv(count, socket.MSG_WAITALL)
        assert len(data) == count
        return data

    with socket.create_connection(("127.0.0.1", 11080), timeout=5) as sock:
        sock.sendall(bytes.fromhex("050100"))
        assert exact(sock, 2) == bytes.fromhex("0500")
        ipv6 = ":" in target
        address = socket.inet_pton(socket.AF_INET6 if ipv6 else socket.AF_INET, target)
        sock.sendall(bytes([5, 1, 0, 4 if ipv6 else 1]) + address + (9012).to_bytes(2, "big"))
        reply = exact(sock, 4)
        assert reply[:3] == bytes([5, 0, 0])
        exact(sock, {1: 4, 4: 16}[reply[3]] + 2)
        sock.sendall(b"probe")
        return sock.recv(128).decode()


def transports(matrix):
    with ExitStack() as stack:
        other, policy = paths_lab.setup(stack)
        mac = policy["dual"]["mac"]
        control = json.loads(run("ip", "-n", other, "-j", "link", "show", "control"))[0]["address"]
        fixture(stack)
        hosts, https, udp = z.endpoints(stack)
        for target, want in [(t.TARGETS[0], t.VIA), (TARGETS6[0], VIA6)]:
            case = snapshot(mac)
            case["profiles"].append(profile("explicit", "proxy", "explicit"))
            case["rules"].append(rule(1, "explicit", "explicit"))
            case["packet"] = dict(zone="explicit", source="127.0.0.1", destination=target,
                                  protocol="tcp", port=9012)
            matrix.compare(case, "proxy")
            actual = explicit(target)
            assert actual == want, actual
        print("PASS explicit SOCKS TCP both families")
        assert t.packet(t.CONTROL, t.TARGETS[0], "tcp", 9012) == t.DIRECT
        assert t.packet(t.CLIENT, t.TARGETS[0], "udp", 9012) == t.DIRECT
        assert t.packet(CLIENT6, TARGETS6[0], "udp", 9012) == CLIENT6
        before = run("nft", "-s", "list", "ruleset")
        choices = t.request(policy, "preview")["paths"]
        case = snapshot(mac)
        case["profiles"] += [profile("lab", "proxy", "tun"), profile("deny", "block", ready=False),
                             profile("assist", "zapret", "scoped")]
        for src, targets in [(t.CLIENT, t.TARGETS), (CLIENT6, TARGETS6)]:
            for dest, key in zip(targets, ["lab", "deny", "wan"]):
                case["rules"].append(rule(len(case["rules"]), key, source=src, mac=mac,
                                          destination=dest))
        case["rules"].append(rule(7, "assist", source=t.CLIENT, mac=mac, destination=z.TARGET))
        case["rules"][0]["mac"] = control
        matrix.reject(dict(case, occupied=[dict(owner="foreign", queue=62232)]), "queue_collision")
        assert len(choices) == 7
        for row in choices:
            item = dict(case["packet"], source=row["source"], destination=row["destination"])
            kind = row["path"]["kind"]
            if kind == "zapret":
                item["port"] = 443
            matrix.compare(dict(case, packet=item), kind, "deny" if kind == "block" else "selected")
        lease, _ = t.start(policy)
        try:
            assert Path("/sys/class/net/b5tun").exists()
            assert run("systemctl", "is-active", "b5-path-zapret.service") == "active"
            for src, targets, via, direct in [(t.CLIENT, t.TARGETS, t.VIA, t.DIRECT),
                                              (CLIENT6, TARGETS6, VIA6, CLIENT6)]:
                for proto in ["tcp", "udp"]:
                    for dest, kind, want in zip(targets, ["proxy", "block", "direct"],
                                                [via, "blocked", direct]):
                        item = dict(case["packet"], source=src, destination=dest, protocol=proto)
                        matrix.compare(dict(case, packet=item), kind, "deny" if kind == "block" else "selected")
                        got = t.packet(src, dest, proto, 9012)
                        assert got == want, (src, dest, proto, got)
            for dst in t.TARGETS:
                for proto in ["tcp", "udp"]:
                    item = dict(case["packet"], source=t.CONTROL, mac=control, destination=dst, protocol=proto)
                    matrix.compare(dict(case, packet=item), "direct")
                    assert t.packet(t.CONTROL, dst, proto, 9012) == t.DIRECT
            print("PASS TUN proxy, direct, deny, control, TCP/UDP v4+v6")
            assert https(hosts[0], other) == 0
            for proto, port in [("tcp", 443), ("udp", 19302)]:
                item = dict(case["packet"], destination=z.TARGET, protocol=proto, port=port)
                matrix.compare(dict(case, packet=item), "zapret")
                assert (https(hosts[0]) if proto == "tcp" else udp()) > 0
            run("systemctl", "stop", "b5-path-zapret.service")
            time.sleep(.3)
            case["profiles"][-1]["ready"] = False
            matrix.compare(dict(case, packet=item), "block", "executor_down")
            assert t.packet(t.CLIENT, z.TARGET, "udp", 19302) == "blocked"
            matrix.compare(dict(case, packet=dict(item, mac=control, source=t.CONTROL)), "direct")
            assert t.packet(t.CONTROL, z.TARGET, "udp", 19302) == t.DIRECT
            print("PASS scoped queue, failure closed and control")
        finally:
            lease.terminate()
            assert lease.wait(15) == 0
        assert before == run("nft", "-s", "list", "ruleset")
        assert not Path("/sys/class/net/b5tun").exists()
        assert "oif b5tun " not in run("ip", "-6", "rule")
        assert https(hosts[0]) == udp() == 0


def wireguard(matrix):
    def compare(sel, other, expected):
        mac = sel["mac"]
        control = json.loads(run("ip", "-n", other, "-j", "link", "show", "control"))[0]["address"]
        case = snapshot(mac)
        state = wg.status()
        assert state["kill_switch"] in ("off", "blocked", "tunnel_only")
        protected = state["kill_switch"] != "off"
        if protected:
            peer = json.loads(run("ip", "-n", t.WAN, "-j", "link", "show", "lab108"))[0]
            ready = state["active"] and not state["stale"] and "UP" in peer["flags"]
            assert not ready or state["kill_switch"] == "tunnel_only"
            assert Path("/sys/class/net/b5wgc").exists() or not ready
            case["profiles"].append(profile("vpn", "wireguard", "wireguard", ready))
            case["rules"].append(rule(1, "vpn", mac=mac))
            case["guards"] = [dict(mac=mac, addresses=[t.CLIENT, CLIENT6], profile="vpn")]
        for src, ctl, dst, want in zip([t.CLIENT, CLIENT6], [t.CONTROL, wg.CONTROL6], wg.TARGETS, expected):
            for proto in ["tcp", "udp"]:
                item = dict(case["packet"], source=src, destination=dst, protocol=proto, port=9108)
                if want == "blocked":
                    matrix.compare(dict(case, packet=item), "block", "executor_down")
                else:
                    matrix.compare(dict(case, packet=item), "wireguard" if want in wg.INSIDE else "direct")
                item.update(source=ctl, mac=control, port=9109)
                matrix.compare(dict(case, packet=item), "direct")

    wg.check(compare)
    print("PASS predictions checked against WireGuard selected/control and failure matrix")


if __name__ == "__main__":
    guard()
    assert sys.argv[1:] in ([], ["vpn"], ["paths"])
    matrix = Matrix()
    if sys.argv[1:] != ["vpn"]:
        negative(matrix, json.loads(run("ip", "-n", t.LAN, "-j", "link", "show", "peer"))[0]["address"])
        transports(matrix)
    if sys.argv[1:] != ["paths"]:
        wireguard(matrix)
    matrix.api("/api/auth/session", 204, "DELETE")
    print("PASS API/agent decisions", matrix.count)
