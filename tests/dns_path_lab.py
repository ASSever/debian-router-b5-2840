"""DNS boundaries on the disposable two-segment release fixture."""
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess as sp
import sys
import tempfile
import time

import dns.flags
import dns.rcode

from resolver_lab import API, LAN, PRIMARY, WAN, dig, guard, save, serve

SERVER = "192.0.2.1"
SERVER6 = "2001:db8:64:1::1"
CLIENT = "192.0.2.100"
CLIENT6 = "2001:db8:64:1::100"
SERVICE = "debian-router-lan-dnsmasq.service"


def upstream(root):
    if not __debug__ or os.geteuid() or not (root / "events").is_file():
        raise RuntimeError("Requires the disposable project VM with assertions enabled")
    guard()
    delayed = False

    def observe(direction, message, tcp):
        nonlocal delayed
        name = message.question[0].name.to_text().lower()
        if not name.endswith(".path.test.") and name != "router.home.arpa.":
            return
        event = dict(ns=time.time_ns(), id=message.id, direction=direction,
                     transport="tcp" if tcp else "udp",
                     label="local" if name == "router.home.arpa." else name.split(".")[0],
                     rcode=dns.rcode.to_text(message.rcode()), tc=bool(message.flags & dns.flags.TC))
        with (root / "events").open("a") as out:
            print(json.dumps(event), file=out)
        if direction == "request" and name == "delay.path.test." and not delayed:
            delayed = True
            time.sleep(5)  # Allow for dnsmasq retrying a SERVFAIL.

    serve(PRIMARY, root / "ready", observe)


@contextlib.contextmanager
def observe_lan(root, client, server, port):
    # Capture only the current test socket, never the segment or the whole DNS service.
    rule = f"host {client} and host {server} and port {port} and port 53"
    with (root / "lan").open("w") as out, (root / "status").open("w") as err:
        proc = sp.Popen(["tcpdump", "-p", "-i", "enp2s0", "-nn", "-tt", "-l", "-s", "512", rule],
                        stdout=out, stderr=err, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
        try:
            for _ in range(50):
                if "listening on" in (root / "status").read_text():
                    break
                assert proc.poll() is None, "LAN observer stopped"
                time.sleep(.04)
            else:
                raise TimeoutError("LAN observer did not start")
            yield
            time.sleep(.25)
            assert proc.poll() is None
        finally:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=4)
    assert proc.returncode == 0
    assert "0 packets dropped by kernel" in (root / "status").read_text().splitlines()


def run_case(root, label, *, via="explicit", server=SERVER, tcp=False, kind="A"):
    client = CLIENT6 if server == SERVER6 else CLIENT
    port = 20000 + secrets.randbelow(12000)
    args = [*LAN, sys.executable, str(Path(__file__).with_name("dns_path.py")),
            "--via", via, "--source", client, "--server", server, "--port", str(port),
            "--type", kind, "--case", "local" if label == "local" else "lab"]
    if label != "local":
        args += ["--label", label]
    if tcp:
        args.append("--tcp")
    with observe_lan(root, client, server, port):
        completed = sp.run(args, text=True, stdout=sp.PIPE, timeout=9)
    result = json.loads(completed.stdout)
    assert completed.returncode == int("error" in result)
    assert result["port"] == port
    packets = []
    lines = (root / "lan").read_text().splitlines()
    result["frames"] = sum(" > " in line for line in lines)
    for line in lines:
        # A TCP handshake is not evidence that a question or answer crossed the LAN.
        prefix = r", length [1-9]\d* " if tcp else r"\.\d+: "
        if not re.search(prefix + rf"{result['id']}(?=[+*%$!| -])", line):
            continue
        packets.append((line.split()[0], "query" if f".{port} > " in line else "reply"))
    result["lan"] = packets
    result["upstream"] = [event for event in events(root)
                          if event["label"] == label and event["ns"] >= result["started_ns"]]
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def events(root):
    return [json.loads(line) for line in (root / "events").read_text().splitlines()]


def success(result, expected="NOERROR"):
    assert result["phase"] == "reply" and result["rcode"] == expected
    assert not result["truncated"]
    if expected == "NOERROR":
        assert result["answers"] > 0
    assert [direction for _, direction in result["lan"]] == ["query", "reply"]


def exchange(result, transport):
    pair = [e for e in result["upstream"] if e["transport"] == transport]
    assert [e["direction"] for e in pair] == ["request", "reply"]
    assert pair[0]["id"] == pair[1]["id"] and pair[0]["ns"] <= pair[1]["ns"]
    return pair[1]


def faults(root):
    prohibit = ["prohibit", SERVER + "/32"]
    sp.check_call([*LAN, "ip", "route", "add", *prohibit])
    try:
        denied = run_case(root, "local", tcp=True)
        assert denied["phase"] == "connect" and denied["error"] == "PermissionError"
        assert not denied["frames"] and not denied["upstream"]
    finally:
        sp.check_call([*LAN, "ip", "route", "del", *prohibit])
    success(run_case(root, "local", tcp=True))

    # Lose only replies in the isolated client's input chain.
    table = "path_" + secrets.token_hex(5)
    rules = f"""create table ip {table}
add chain ip {table} input {{ type filter hook input priority 0; }}
add rule ip {table} input ip saddr {SERVER} udp sport 53 counter drop
"""
    sp.run([*LAN, "nft", "-f", "-"], input=rules, text=True, check=True)
    try:
        lost = run_case(root, "local")
        assert lost["phase"] == "receive" and lost["error"] == "TimeoutError"
        assert [d for _, d in lost["lan"]] == ["query", "reply"] and not lost["upstream"]
        counters = sp.check_output([*LAN, "nft", "list", "table", "ip", table], text=True)
        assert re.search(r"counter packets [1-9]", counters)
    finally:
        sp.check_call([*LAN, "nft", "delete", "table", "ip", table])
    success(run_case(root, "local"))

    # Pause only the disposable LAN service. Leave its bound sockets in place.
    pid = int(sp.check_output(["systemctl", "show", "-P", "MainPID", SERVICE]))
    assert pid > 1 and Path(f"/proc/{pid}/exe").resolve().name == "dnsmasq"
    with os.fdopen(os.pidfd_open(pid), "rb", buffering=0) as handle:
        signal.pidfd_send_signal(handle.fileno(), signal.SIGSTOP)
        try:
            silent = run_case(root, "local")
            assert silent["phase"] == "receive" and silent["error"] == "TimeoutError"
            assert [d for _, d in silent["lan"]] == ["query"] and not silent["upstream"]
        finally:
            signal.pidfd_send_signal(handle.fileno(), signal.SIGCONT)
    success(run_case(root, "local"))

    late = run_case(root, "delay")
    assert len(late["upstream"]) == 1 and late["upstream"][0]["direction"] == "request"
    success(late, "SERVFAIL")
    local = run_case(root, "local")
    success(local)
    assert not local["upstream"]
    for _ in range(60):
        if any(e["label"] == "delay" and e["direction"] == "reply" for e in events(root)):
            break
        time.sleep(.05)
    delayed = [e for e in events(root) if e["label"] == "delay"]
    assert len(delayed) >= 2 and delayed[0]["id"] == delayed[1]["id"]
    assert delayed[1]["direction"] == "reply" and delayed[1]["ns"] > late["received_ns"]
    assert local["received_ns"] < delayed[1]["ns"]
    print("PASS late upstream and local answer during delay", json.dumps(delayed))


def check(request, lease_dns):
    guard()
    if lease_dns != SERVER:
        raise ValueError("Supply the option 6 value from the stage67-lan lease")
    original = request(API)["config"]
    resolver_file = Path("/etc/resolv.conf").read_bytes()
    profile = dict(original, primary=PRIMARY, backup="", resolver=dict(transport="udp", fallback="closed"))
    address = [PRIMARY + "/24", "dev", "peer"]
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as cleanup:
        root = Path(folder)
        (root / "events").touch()
        sp.check_call([*WAN, "ip", "addr", "add", *address])
        cleanup.callback(sp.check_call, [*WAN, "ip", "addr", "del", *address])
        server = sp.Popen([*WAN, sys.executable, __file__, folder])
        cleanup.callback(server.wait, timeout=6)
        cleanup.callback(server.terminate)
        for _ in range(50):
            if (root / "ready").exists():
                break
            time.sleep(.1)
        assert server.poll() is None and (root / "ready").exists()
        cleanup.callback(save, request, original)
        save(request, profile)
        for tcp in (False, True):
            for via, dest in [("dhcp", lease_dns), ("explicit", SERVER)]:
                local = run_case(root, "local", via=via, server=dest, tcp=tcp)
                success(local)
                assert not local["upstream"]
        for label, kind, tcp, dest in [("cache", "A", False, SERVER),
                                       ("tcp", "AAAA", True, SERVER),
                                       ("v6", "A", False, SERVER6),
                                       ("missing", "A", False, SERVER),
                                       ("missing", "AAAA", True, SERVER6)]:
            answer = run_case(root, label, server=dest, tcp=tcp, kind=kind)
            success(answer, "NXDOMAIN" if label == "missing" else "NOERROR")
            assert exchange(answer, "udp")["rcode"] == answer["rcode"]
        for tcp in (False, True):
            for label, kind, value in [("cache", "A", "192.0.2.53"), ("tcp", "AAAA", "2001:db8::53")]:
                hit = run_case(root, label, via="dhcp", server=lease_dns, kind=kind, tcp=tcp)
                success(hit)
                assert not hit["upstream"]
                dig(label + ".path.test.", value, kind=kind, tcp=tcp)
        retry = run_case(root, "truncate")
        success(retry)
        assert exchange(retry, "udp")["tc"] and not exchange(retry, "tcp")["tc"]
        faults(root)
    assert request(API)["config"] == original
    assert Path("/etc/resolv.conf").read_bytes() == resolver_file
    print("PASS DNS path, original DNS policy restored")


if __name__ == "__main__":
    upstream(Path(sys.argv[1]))
