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
def topology(shared=False):
    assert os.geteuid() == 0 and IPERF
    assert not Path("/run/debian-router-sqm").exists()
    assert run("systemctl", "show", UNIT, "-P", "LoadState") == "not-found"
    created = []
    try:
        for name, ns in NS.items():
            if name == 'switch':
                continue
            run("ip", "netns", "add", ns)
            created.append(ns)
            run("ip", "-n", ns, "link", "set", "lo", "up")
            if name in ("router", "line"):
                run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", ns=name)
        if shared:
            switch(created)
        else:
            link("router", "lan0", "left", "client0", 3)
            link("router", "lan1", "right", "client1", 4)
        link("router", WAN, "line", "slowup", 1)
        link("line", "slowdown", "server", "target0", 2)
        if not shared:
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
    device = LAN if profile.get("clients") else WAN
    if profile.get("clients"):
        profile = {"clients": profile["clients"], **profile}
    packed = base64.urlsafe_b64encode(json.dumps(profile, separators=(",", ":")).encode()).decode().rstrip("=")
    props = ["NetworkNamespacePath=/run/netns/" + NS["router"], "RuntimeDirectory=debian-router-sqm",
             "RuntimeDirectoryMode=0700", "KillMode=mixed", "Type=notify", "NotifyAccess=main", "TimeoutStartSec=10s",
             "RuntimeMaxSec=180s", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes",
             "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
             "ExecStopPost=" + exe + " sqm-cleanup"]
    run("systemd-run", "--quiet", "--collect", "--unit=" + UNIT, *["-p" + p for p in props],
        "--", exe, "sqm-run", device, packed)
    assert json.loads(router(exe, "sqm-status", WAN, LAN))["active"]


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


LAN = "enp2s0"
MACS = ("02:00:00:00:55:01", "02:00:00:00:55:02")
LIMITED = dict(PROFILE, mode="fq_codel", clients=[
    dict(mac=MACS[0], up_kbit=3500, down_kbit=5000, priority="normal")])
HIGH = dict(PROFILE, mode="fq_codel", clients=[
    dict(mac=mac, up_kbit=15000, down_kbit=18000, priority=priority)
    for mac, priority in zip(MACS, ("high", "low"))])


def switch(created):
    # The switch and both ends of every pair live only in temporary test namespaces.
    NS["switch"] = "b5lab-switch"
    run("ip", "netns", "add", NS["switch"])
    created.append(NS["switch"])
    run("ip", "-n", NS["switch"], "link", "add", "br0", "type", "bridge")
    run("ip", "-n", NS["switch"], "link", "set", "br0", "up")
    for j, (name, dev) in enumerate((("router", LAN), ("left", "c0"), ("right", "c1"))):
        port = "p"+str(j)
        run("ip", "-n", NS[name], "link", "add", dev, "type", "veth", "peer", "name", port, "netns", NS["switch"])
        run("ip", "-n", NS["switch"], "link", "set", port, "master", "br0", "up")
        if j:
            run("ip", "-n", NS[name], "link", "set", dev, "address", MACS[j-1])
        run("ip", "-n", NS[name], "link", "set", dev, "up")
        run("ip", "-n", NS[name], "addr", "add", f"2001:db8:3::{j+1}/64", "dev", dev, "nodad")
        if j != 1:
            run("ip", "-n", NS[name], "addr", "add", f"198.18.3.{j+1}/24", "dev", dev)
    lease(20)
    routes("right", 3, 1)
    run("ip", "-n", NS["left"], "-6", "route", "add", "default", "via", "2001:db8:3::1")


def lease(last):
    address = f"198.18.3.{last}"
    daemon = sp.Popen(["ip","netns","exec",NS["router"],"dnsmasq","--conf-file=/dev/null",
                       "--keep-in-foreground","--port=0","--pid-file=","--interface="+LAN,
                       "--bind-dynamic","--leasefile-ro","--no-ping","--no-hosts",
                       "--dhcp-range=198.18.3.20,198.18.3.40,255.255.255.0,5m",
                       "--dhcp-host="+MACS[0]+","+address])
    try:
        time.sleep(.35)
        assert daemon.poll() is None
        log = run("busybox","udhcpc","-f","-n","-q","-i","c0","-s","/bin/true","-t","4","-T","1",
                  ns="left",stderr=sp.STDOUT)
        assert "lease of "+address+" obtained" in log, log
        run("ip","-n",NS["left"],"-4","addr","flush","dev","c0")
        run("ip","-n",NS["left"],"addr","add",address+"/24","dev","c0")
        run("ip","-n",NS["left"],"route","replace","default","via","198.18.3.1")
    finally:
        daemon.terminate()
        daemon.wait(timeout=4)


def pair(label, reverse, ipv6, ids):
    target = "2001:db8:2::2" if ipv6 else TARGET
    direction = "down" if reverse else "up"
    device = "b5sqmd" if reverse else "b5sqmu"
    def counters():
        if not ids:
            return {}
        return {row["handle"]: (row["stats"]["bytes"], row["stats"]["drops"])
                for row in json.loads(router("tc","-s","-j","class","show","dev",device))
                if row["class"]=="htb"}
    before = counters()
    jobs = []
    def launch(ns, *args, pipe=False):
        job = sp.Popen(["ip","netns","exec", NS[ns],IPERF,*args],stdout=sp.PIPE if pipe else sp.DEVNULL)
        jobs.append(job)
        return job
    try:
        for port in ("5211","5212"):
            launch("server","-s","-1","-p",port)
        time.sleep(.3)
        cpu,idle,_ = usage()
        clients = [launch(ns,"-c",target,"-J","-p",port,"-t","6","-O","1","-P","2",
                          *(["-R"] if reverse else []),pipe=True)
                   for ns,port in (("left","5211"),("right","5212"))]
        time.sleep(1)
        ping = run("ping","-i",".08","-c","55","-W","2",target,ns="left")
        rates = [round(json.loads(p.communicate(timeout=14)[0])["end"]["sum_received"]["bits_per_second"]/1e6,2)
                 for p in clients]
        total,unused,_ = usage()
        after = counters()
        counts = [after[k][0]-before[k][0] for k in ids]
        drops = [after[k][1]-before[k][1] for k in ids]
        rtt = sorted(float(l.split("time=")[1].split()[0]) for l in ping.splitlines() if "time=" in l)
        memory = int(run("systemctl","show",UNIT,"-P","MemoryCurrent")) if ids else 0
        record = dict(mbps=rates,cpu=round(100*(1-(unused-idle)/(total-cpu)),2),loss=55-len(rtt),
                      tc_bytes=counts,drops=drops,p95=rtt[int(.95*len(rtt))],worker_bytes=memory)
        print("measurement",label+("6" if ipv6 else "4"),direction,json.dumps(record,separators=(",",":")),flush=True)
        if ids:
            assert all(.75 < count*8/7e6/rate < 1.45 for count,rate in zip(counts,rates)), record
            assert sum(rates) <= (18 if reverse else 15)*1.1
        if label=="cap":
            limit = 5 if reverse else 3.5
            assert limit*.78 <= rates[0] <= limit*1.1 and rates[1] > limit*1.3, record
        if label=="priority":
            assert rates[0]>rates[1]*1.3 and rates[1]>.5,record
        if label=="fair":
            assert min(rates)>.65*max(rates),record
        if not ids:
            assert sum(rates)>19,record
    finally:
        for job in jobs:
            if job.poll() is None:
                job.terminate()
            job.wait(timeout=4)


def client_benchmark(exe):
    with topology(shared=True):
        original = router("tc","-j","qdisc","show")
        rules = [router("ip",f,"rule") for f in ("-4","-6")]
        nft = router("nft","-s","list","ruleset")
        pair("offpair",False,False,[])
        start(exe,LIMITED)
        for version in (False,True):
            if version:
                lease(31)
                run("ip","-n",NS["left"],"-6","addr","del","2001:db8:3::2/64","dev","c0")
                run("ip","-n",NS["left"],"-6","addr","add","2001:db8:3::31/64","dev","c0","nodad")
                pair("cap",False,False,["b500:11","b500:10"])
            for reverse in (False,True):
                pair("cap",reverse,version,["b500:11","b500:10"])
        stop()
        for label,profile in (("fair",dict(HIGH,clients=[dict(c,priority="normal") for c in HIGH["clients"]])),
                              ("priority",HIGH)):
            start(exe,profile)
            pair(label,False,False,["b500:11","b500:12"])
            pair(label,True,True,["b500:11","b500:12"])
            stop()
        assert router("tc","-j","qdisc","show")==original
        assert rules==[router("ip",f,"rule") for f in ("-4","-6")]
        assert nft==router("nft","-s","list","ruleset")
        pair("offpair",True,True,[])
        print("PASS 115 concurrent caps and control, DHCP change, IPv6 change, fairness, priorities, counters and restore")


if __name__ == "__main__":
    assert len(sys.argv) == 3 and sys.argv[1] == "--isolated"
    benchmark(str(Path(sys.argv[2]).resolve(strict=True)))
    client_benchmark(str(Path(sys.argv[2]).resolve(strict=True)))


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
    assert initial["lan"] == LAN and initial["clients_available"]
    lan_root = run("tc", "-j", "qdisc", "show", "dev", LAN)
    rules = [run("ip", f, "rule") for f in ("-4", "-6")]
    edge = run("nft", "-s", "list", "table", "inet", "debian_router_edge")
    change(initial["revision"], dict(LIMITED, clients=LIMITED["clients"]*2), 400)
    change(initial["revision"], dict(LIMITED, mode="cake"), 400)
    run("tc", "qdisc", "add", "dev", LAN, "clsact")
    try:
        change(initial["revision"], LIMITED, 409)
        assert "clsact" in run("tc", "-j", "qdisc", "show", "dev", LAN)
    finally:
        run("tc", "qdisc", "del", "dev", LAN, "clsact")
    for action in ("disable", "loss", "restart"):
        active = change(request(api)["revision"], LIMITED)
        assert active["active"] and active["profile"] == LIMITED
        assert original == run("tc", "-j", "qdisc", "show", "dev", WAN)
        assert "clsact" in run("tc", "-j", "qdisc", "show", "dev", LAN)
        assert not list(Path("/run/debian-router-agent").glob("sqm-*"))
        assert "@profile" in run("systemctl", "show", unit, "-P", "ExecStart")
        assert rules == [run("ip", f, "rule") for f in ("-4", "-6")]
        assert edge == run("nft", "-s", "list", "table", "inet", "debian_router_edge")
        change(active["revision"], PROFILE, 409)
        if action == "disable":
            change(active["revision"], None)
        elif action == "loss":
            run("tc", "filter", "del", "dev", "b5sqmu", "parent", "b500:", "pref", "41151")
        else:
            run("systemctl", "restart", "debian-router-agent")
        restored()
        assert lan_root == run("tc", "-j", "qdisc", "show", "dev", LAN)
    print("PASS 115 LAN ownership, credentials, duplicate MAC, stale, WAN unchanged, drift, restart and disable")
    exe = "/opt/debian-router-b5-2840/agent-current/router-agent"
    benchmark(exe)
    client_benchmark(exe)
