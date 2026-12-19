"""Run as root only inside the disposable two-segment release VM."""
import json
import os
from pathlib import Path
import selectors
import subprocess as sp
import sys
import time
from contextlib import ExitStack

from tun_lab import run, ns, spawn

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
CLIENT = "192.0.2.100"
CONTROL = "192.0.2.101"
LAN = "stage67-lan"
WAN = "stage67-wan"
DIRECT = "100.76.10.100"
VIA = "100.76.10.101"
TARGETS = ["198.51.100.2", "198.51.100.3", "198.51.100.4"]
LAB = str(Path(__file__).with_name("tun_lab.py"))
POLICY = dict(client=CLIENT, proxy=TARGETS[0], block=TARGETS[1], group="lab", seconds=15)


def request(policy, *args, reject=False):
    reply = sp.run([AGENT, "transparent", *args], input=json.dumps(policy),
                   text=True, capture_output=True, timeout=10)
    if reject:
        assert reply.returncode != 0
    else:
        assert reply.returncode == 0, reply.stderr
        return json.loads(reply.stdout)


def start(policy):
    rev = request(policy, "preview")["revision"]
    p = sp.Popen([AGENT, "transparent", "apply", rev], stdin=sp.PIPE,
                 stdout=sp.PIPE, text=True)
    p.stdin.write(json.dumps(policy))
    p.stdin.close()
    with selectors.DefaultSelector() as sel:
        sel.register(p.stdout, selectors.EVENT_READ)
        assert sel.select(12)
    status = p.stdout.readline().split()
    assert status[:2] == ["active", rev], status
    return p, int(status[-1])


def packet(client, dst, proto="tcp", port=9011):
    return ns('b5-control-'+str(os.getpid()) if client==CONTROL else LAN, sys.executable, LAB, "probe", dst, proto, str(port), client)


def check(stack):
    if os.getuid() or run("systemd-detect-virt", "--vm") != "kvm":
        raise RuntimeError("requires root in the release VM")
    for name in (LAN, WAN):
        ns(name, "ip", "link", "show", "peer")

    def add(prefix, action, *spec):
        run(*prefix, action, "add", *spec)
        stack.callback(run, *prefix, action, "del", *spec)

    other = "b5-control-"+str(os.getpid())
    run("ip","netns","add",other)
    stack.callback(run,"ip","netns","del",other)
    ns(LAN,"ip","link","add","link","peer","name","control","netns",other,"type","macvlan","mode","bridge")
    ns(other,"ip","link","set","control","up")
    ns(other,"ip","addr","add",CONTROL+"/24","dev","control")
    ns(other,"ip","route","add","default","via","192.0.2.1")
    add(["ip"], "addr", VIA+"/32", "dev", "enp1s0")
    add(["ip"], "route", "198.51.100.0/24", "via", "100.76.10.1", "dev", "enp1s0")
    for target in TARGETS:
        add(["ip", "-n", WAN], "addr", target+"/32", "dev", "lo")
        spawn(stack, WAN, sys.executable, LAB, "echo", target, "tcp", "9011")
    time.sleep(.5)
    before = run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    explicit = run("systemctl", "show", "debian-router-sing-box", "-P", "MainPID")
    for addr in TARGETS:
        assert packet(CLIENT, addr) == DIRECT
    for bad in [dict(client=CONTROL+"!"), dict(proxy="127.0.0.1"), dict(seconds=0),
                dict(proxy="192.0.2.1"), dict(group="missing")]:
        request(dict(POLICY, **bad), "preview", reject=True)
    request(POLICY, "apply", "stale", reject=True)
    run("ip", "rule", "add", "pref", "24170", "lookup", "main")
    try:
        request(POLICY, "preview", reject=True)
    finally:
        run("ip", "rule", "del", "pref", "24170", "lookup", "main")
    print("PASS invalid, conflict and stale policy")
    lease, worker = start(POLICY)
    try:
        actual = packet(CLIENT, TARGETS[0])
        if actual != VIA:
            print(run("nft","list","table","inet","b5_transparent"))
            print(run("nft","list","chain","inet","debian_router_edge","forward"))
            print("actual",actual)
        assert actual == VIA
        assert packet(CONTROL, TARGETS[0]) == DIRECT
        assert packet(CLIENT, TARGETS[2]) == DIRECT
        assert packet(CLIENT, TARGETS[1]) == "blocked"
        assert ns(LAN, "dig", "@192.0.2.1", "router.home.arpa", "A", "+short") == "192.0.2.1"
        assert explicit == run("systemctl", "show", "debian-router-sing-box", "-P", "MainPID")
        assert run("curl","-fsS","--max-time","4","--noproxy","","--proxy","socks5h://127.0.0.1:11080","http://via.lab.test:18996") == "127.0.0.2"
        print("PASS proxy, control, direct, block, DNS and explicit PID")
        os.kill(worker, 15)
        time.sleep(.5)
        assert packet(CLIENT, TARGETS[0]) in ("blocked", "")
        assert packet(CONTROL, TARGETS[0]) == DIRECT
        assert lease.wait(20) == 0
    finally:
        if lease.poll() is None:
            lease.terminate()
            lease.wait(12)
    assert packet(CLIENT, TARGETS[0]) == DIRECT
    for _ in range(10):
        lease, _ = start(POLICY)
        lease.terminate()
        assert lease.wait(12) == 0
    lost, _ = start(dict(POLICY, seconds=10))
    lost.kill()
    lost.wait(5)
    time.sleep(11)
    assert packet(CLIENT, TARGETS[0]) == DIRECT
    assert before == run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    assert "24170" not in run("ip", "rule")
    assert "b5tun" not in run("ip", "-br", "link")
    print("PASS fail-closed, timeout, launcher loss and SIGTERM rollback")


if __name__ == "__main__":
    with ExitStack() as stack:
        check(stack)
