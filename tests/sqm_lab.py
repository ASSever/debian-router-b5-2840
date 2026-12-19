"""Run as root, exclusively in newly created namespaces. No physical NIC is moved."""
import base64
import contextlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess as sp
import sys
import time

UNIT = "b5-lab-sqm"
WAN = "enp1s0"
NS = {name: "b5lab-" + name for name in ("left", "right", "router", "line", "server")}
PROFILE = dict(mode="cake", up_kbit=15000, down_kbit=18000, overhead=18)
IPERF = shutil.which("iperf3")
TARGET = "198.18.2.2"


def run(*args, ns=None, **options):
    command = (["ip", "netns", "exec", NS[ns]] if ns else []) + list(args)
    return sp.check_output(command, text=True, timeout=25, **options).strip()


def router(*args):
    return run(*args, ns="router")


def link(a, left, b, right, subnet):
    run("ip", "-n", NS[a], "link", "add", left, "type", "veth", "peer", "name", right, "netns", NS[b])
    for name, dev, suffix in ((a, left, 1), (b, right, 2)):
        run("ip", "-n", NS[name], "link", "set", dev, "up")
        run("ip", "-n", NS[name], "addr", "add", f"198.18.{subnet}.{suffix}/24", "dev", dev)
        run("ip", "-n", NS[name], "addr", "add", f"2001:db8:{subnet}::{suffix}/64", "dev", dev, "nodad")


def routes(ns, subnet, via):
    for family, gateway in (("-4", f"198.18.{subnet}.{via}"), ("-6", f"2001:db8:{subnet}::{via}")):
        run("ip", "-n", NS[ns], family, "route", "add", "default", "via", gateway)


@contextlib.contextmanager
def topology():
    assert os.geteuid() == 0 and IPERF
    assert not Path("/run/debian-router-sqm").exists()
    assert run("systemctl", "show", UNIT, "-P", "LoadState") == "not-found"
    created = []
    try:
        for name, ns in NS.items():
            run("ip", "netns", "add", ns)
            created.append(ns)
            run("ip", "-n", ns, "link", "set", "lo", "up")
            if name in ("router", "line"):
                run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", ns=name)
        link("router", "lan0", "left", "client0", 3)
        link("router", "lan1", "right", "client1", 4)
        link("router", WAN, "line", "slowup", 1)
        link("line", "slowdown", "server", "target0", 2)
        routes("left", 3, 1)
        routes("right", 4, 1)
        routes("router", 1, 2)
        routes("server", 2, 1)
        routes("line", 1, 1)
        for port in ("slowup", "slowdown"):
            run("tc", "qdisc", "add", "dev", port, "root", "netem", "delay", "4ms", "rate", "25mbit",
                "limit", "180", ns="line")
        run("ping", "-c", "2", "-W", "2", TARGET, ns="left")
        run("ping", "-6", "-c", "1", "-W", "2", "2001:db8:2::2", ns="right")
        yield
    finally:
        if NS["router"] in created:
            stop()
        for ns in reversed(created):
            run("ip", "netns", "del", ns)


def start(exe, profile):
    packed = base64.urlsafe_b64encode(json.dumps(profile, separators=(",", ":")).encode()).decode().rstrip("=")
    props = ["NetworkNamespacePath=/run/netns/" + NS["router"], "RuntimeDirectory=debian-router-sqm",
             "RuntimeDirectoryMode=0700", "KillMode=mixed", "Type=notify", "NotifyAccess=main", "TimeoutStartSec=10s",
             "RuntimeMaxSec=180s", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes",
             "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
             "ExecStopPost=" + exe + " sqm-cleanup"]
    run("systemd-run", "--quiet", "--collect", "--unit=" + UNIT, *["-p" + p for p in props],
        "--", exe, "sqm-run", WAN, packed)
    assert json.loads(router(exe, "sqm-status", WAN))["active"]


def stop():
    if run("systemctl", "show", UNIT, "-P", "LoadState") == "loaded":
        run("systemctl", "stop", UNIT)
    for _ in range(50):
        if run("systemctl", "show", UNIT, "-P", "LoadState") == "not-found":
            return
        time.sleep(.1)
    raise AssertionError("lab worker not collected")


def usage():
    fields = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    free = int(next(l for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemAvailable:")).split()[1])
    return sum(fields), fields[3] + fields[4], free


def measure(label, reverse, expected):
    direction = "down" if reverse else "up"
    dev = "b5sqmd" if reverse else "b5sqmu"
    def counter():
        if label == "off":
            return 0, 0
        data = json.loads(router("tc", "-s", "-j", "qdisc", "show", "dev", dev))[0]
        return data["bytes"], data["drops"]
    before, lost = counter()
    server = sp.Popen(["ip", "netns", "exec", NS["server"], IPERF, "-s", "-1"], stdout=sp.DEVNULL)
    try:
        time.sleep(.3)
        cpu, idle, free = usage()
        client = sp.Popen(["ip", "netns", "exec", NS["left"], IPERF, "-c", TARGET, "-J",
                           "-t", "6", "-O", "1", "-P", "2"] + (["-R"] if reverse else []), stdout=sp.PIPE)
        try:
            time.sleep(1)
            ping = run("ping", "-i", ".08", "-c", "55", "-W", "2", TARGET, ns="left")
            out = json.loads(client.communicate(timeout=14)[0])
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
        total, unused, avail = usage()
        times = sorted(float(l.split("time=")[1].split()[0]) for l in ping.splitlines() if "time=" in l)
        assert len(times) >= 45, len(times)
        after, dropped = counter()
        memory = 0 if label == "off" else int(run("systemctl", "show", UNIT, "-P", "MemoryCurrent"))
        result = dict(worker_bytes=memory, mbps=round(out["end"]["sum_received"]["bits_per_second"]/1e6, 2),
                      p50=statistics.median(times), p95=times[int(len(times)*.95)],
                      cpu=round(100*(1-(unused-idle)/(total-cpu)), 2), available_delta_kib=avail-free,
                      ping_loss=55-len(times), tc_bytes=after-before, tc_drops=dropped-lost)
        print("measurement", label, direction, json.dumps(result, separators=(",", ":")), flush=True)
        if expected:
            assert after > before and expected*.78 <= result["mbps"] <= expected*1.10, result
        return result
    finally:
        try:
            server.wait(timeout=2)
        except sp.TimeoutExpired:
            server.terminate()
            server.wait(timeout=4)


def benchmark(exe):
    with topology():
        original = router("tc", "-j", "qdisc", "show", "dev", WAN)
        baseline = [measure("off", reverse, None) for reverse in [False, True]]
        for mode in ("cake", "fq_codel"):
            start(exe, dict(PROFILE, mode=mode))
            for i, rate in enumerate([15, 18]):
                actual = measure(mode, bool(i), rate)
                assert actual["p95"] < baseline[i]["p95"], (mode, actual, baseline[i])
            stop()
            assert router("tc", "-j", "qdisc", "show", "dev", WAN) == original
            assert "b5sqm" not in router("ip", "-br", "link")
        for cycle in range(32):
            start(exe, dict(PROFILE, mode=("cake","fq_codel")[cycle % 2]))
            stop()
            current = router("tc", "-j", "qdisc", "show", "dev", WAN)
            assert current == original, (cycle, current, original)
            assert "b5sqm" not in router("ip", "-br", "link")
        print("PASS 114 repeated teardown, 32 cycles")
        print("PASS 114 CAKE, HTB/fq_codel, lower loaded p95 both directions, original queues restored")


if __name__ == "__main__":
    assert len(sys.argv) == 3 and sys.argv[1] == "--isolated"
    benchmark(str(Path(sys.argv[2]).resolve(strict=True)))


def check(request):
    """Authenticated appliance checks. Never run these on a physical interface."""
    import socket
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    api = "/api/network/sqm"
    unit = "debian-router-sqm.service"
    initial = request(api)
    assert initial["device"] == WAN and initial["available"] and not initial["active"], initial
    assert initial["cake"] and initial["fq_codel"]
    original = run("tc", "-j", "qdisc", "show", "dev", WAN)

    def change(revision, profile, expected=200):
        return request(api, expected, "PUT", dict(profile=profile, revision=revision))

    def restored():
        for _ in range(45):
            if run("systemctl", "show", unit, "-P", "LoadState") == "not-found":
                break
            time.sleep(.2)
        from urllib.error import URLError
        for attempt in range(30):
            try:
                status = request(api)
                break
            except URLError:
                if attempt == 29:
                    raise
                time.sleep(.3)
        assert not status["active"] and status["available"], status
        assert original == run("tc", "-j", "qdisc", "show", "dev", WAN)
        assert "b5sqm" not in run("ip", "-br", "link")

    change(initial["revision"], dict(PROFILE, up_kbit=0), 400)
    change("0" * 64, PROFILE, 409)
    run("tc", "qdisc", "add", "dev", WAN, "clsact")
    try:
        change(initial["revision"], PROFILE, 409)
        assert "clsact" in run("tc", "-j", "qdisc", "show", "dev", WAN)
    finally:
        run("tc", "qdisc", "del", "dev", WAN, "clsact")
    for mode in ("cake", "fq_codel"):
        active = change(request(api)["revision"], dict(PROFILE, mode=mode))
        assert active["active"] and active["profile"]["mode"] == mode
        assert run("systemctl", "show", unit, "-P", "KillMode") == "mixed"
        assert run("systemctl", "show", unit, "-P", "NoNewPrivileges") == "yes"
        assert run("systemctl", "show", unit, "-P", "CapabilityBoundingSet") == "cap_net_admin"
        assert run("systemctl", "show", unit, "-P", "ProtectSystem") == "strict"
        change(initial["revision"], None, 409)
        run("ping", "-c", "2", "-I", WAN, "100.76.10.1")
        if mode == "cake":
            change(active["revision"], None)
        else:
            run("systemctl", "kill", "--signal=KILL", "--kill-whom=main", unit)
        restored()
    change(request(api)["revision"], PROFILE)
    run("systemctl", "restart", "debian-router-agent")
    restored()
    print("PASS 114 API stale, invalid, foreign clsact, unit restrictions, disable, SIGKILL and agent restart")
    benchmark("/opt/debian-router-b5-2840/agent-current/router-agent")
