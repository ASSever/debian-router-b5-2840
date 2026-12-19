"""Cross-path matrix. Disposable two-segment Debian 13 KVM only."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time

from dual_lab import CLIENT6, TARGETS6, VIA6
import transparent_lab as t
from tun_lab import run, ns, spawn
import zapret_lab as z


def setup(stack):
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    def add(prefix, action, *spec):
        run(*prefix, action, "add", *spec)
        stack.callback(run, *prefix, action, "del", *spec)

    other = "b5-control-"+str(os.getpid())
    run("ip", "netns", "add", other)
    stack.callback(run, "ip", "netns", "del", other)
    ns(t.LAN, "ip", "link", "add", "link", "peer", "name", "control", "netns",
       other, "type", "macvlan", "mode", "bridge")
    ns(other, "ip", "link", "set", "control", "up")
    ns(other, "ip", "addr", "add", t.CONTROL+"/24", "dev", "control")
    ns(other, "ip", "route", "add", "default", "via", "192.0.2.1")
    add(["ip"], "addr", t.VIA+"/32", "dev", "enp1s0")
    add(["ip"], "route", "198.51.100.0/24", "via", "100.76.10.1", "dev", "enp1s0")
    add(["ip", "-6"], "route", "2001:db8:99::/64", "via", "2001:db8:64:2::2",
        "dev", "enp1s0", "onlink")
    for addr in t.TARGETS + TARGETS6:
        add(["ip", "-n", t.WAN], "addr", addr+("/128" if ":" in addr else "/32"), "dev", "lo")
        for proto in ["tcp", "udp"]:
            spawn(stack, t.WAN, sys.executable, t.LAB, "echo", addr, proto, "9012")
    mac = json.loads(run("ip", "-n", t.LAN, "-j", "link", "show", "peer"))[0]["address"]
    policy = dict(t.POLICY, seconds=100, dual=dict(client=CLIENT6, proxy=TARGETS6[0],
                                                 block=TARGETS6[1], mac=mac),
                  paths=dict(direct=t.TARGETS[2], direct6=TARGETS6[2], zapret=z.TARGET))
    return other, policy


def synthetic(stack, current, apply):
    p = current()
    q = json.loads(json.dumps(p))
    q["groups"][0]["selected"] = q["groups"][0]["members"][1]
    apply(q)
    stack.callback(apply, p)


def check(request, current, apply):
    with ExitStack() as stack:
        other, policy = setup(stack)
        synthetic(stack, current, apply)
        hosts, https, udp = z.endpoints(stack)
        # Populate the traffic accounting sets for both clients before comparing.
        assert t.packet(t.CONTROL, t.TARGETS[0], "tcp", 9012) == t.DIRECT
        assert t.packet(t.CLIENT, t.TARGETS[0], "udp", 9012) == t.DIRECT
        assert t.packet(CLIENT6, TARGETS6[0], "udp", 9012) == CLIENT6
        before = run("nft", "-s", "list", "ruleset")
        first = request("/api/zapret/status")
        assert not first["active"] and not first["queued"]
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        old = tmp/"legacy.json"
        old.write_text(json.dumps(dict(lan_interface="enp2s0", wan_interface="enp1s0",
                       lan_prefix="192.0.2.0/24", lan_address="192.0.2.1",
                       target_ip=t.TARGETS[0], probe_url="https://probe.test/")))
        legacy = [str(z.RELEASE/"router-failover"), "-config", str(old)]
        profile = json.loads(run(*legacy, "show-profile"))
        assert profile["name"] == "legacy-single-target"
        assert [x["kind"] for x in profile["order"]] == ["zapret", "proxy"]
        t.request(dict(policy, paths=dict(policy["paths"], zapret=t.TARGETS[0])),
                  "preview", reject=True)
        run("nft", "create", "table", "ip", "b5_failover")
        try:
            t.request(policy, "preview", reject=True)
        finally:
            run("nft", "delete", "table", "ip", "b5_failover")
        choices = t.request(policy, "preview")["paths"]
        assert len(choices) == 7 and len({r["destination"] for r in choices}) == 7
        assert {r["path"]["kind"] for r in choices} == {"proxy", "direct", "zapret", "block"}
        lease, _ = t.start(policy)
        try:
            blocked = sp.run(legacy, capture_output=True, timeout=4)
            assert blocked.returncode and b"already owned" in blocked.stderr
            assert not request("/api/zapret/status")["compatible"]
            assert https(hosts[0], other) == 0
            for src, targets, via, direct in [(t.CLIENT, t.TARGETS, t.VIA, t.DIRECT),
                                              (CLIENT6, TARGETS6, VIA6, CLIENT6)]:
                for proto in ("tcp", "udp"):
                    actual = [t.packet(src, addr, proto, 9012) for addr in targets]
                    print("echo", src, proto, actual)
                    assert actual == [via, "blocked", direct]
            for addr in t.TARGETS:
                for proto in ("tcp", "udp"):
                    assert t.packet(t.CONTROL, addr, proto, 9012) == t.DIRECT
            assert ns(t.LAN, "dig", "+short", "@192.0.2.1", "router.home.arpa") == "192.0.2.1"
            def queue():
                return run("nft", "list", "chain", "inet", "b5_transparent", "assisted")
            assert "packets 0 bytes 0" in queue()
            assert https(hosts[0]) > 0 and udp() > 0
            assert re.search(r"packets [1-9]", queue())
            print("PASS 105 dual TCP/UDP direct, group, block, scoped queue, control and DNS")
            run("systemctl", "stop", "b5-path-zapret.service")
            time.sleep(.2)
            assert t.packet(t.CLIENT, z.TARGET, "udp", 19302) == "blocked"
            assert t.packet(t.CONTROL, z.TARGET, "udp", 19302) == t.DIRECT
        finally:
            lease.terminate()
            assert lease.wait(15) == 0
        assert before == run("nft", "-s", "list", "ruleset")
        assert first == request("/api/zapret/status")
        assert https(hosts[0]) == udp() == 0
        print("PASS 105 legacy conflict, queue loss closed, disabled and restored")
