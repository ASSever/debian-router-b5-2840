"""Scoped stock profile in disposable namespaces. Never enable the host unit."""
from contextlib import ExitStack
from pathlib import Path
import json
import os
import resource
import socket
import ssl
import subprocess as sp
import sys
import time

from tun_lab import run, ns, spawn
import zapret_lab as lab
from path_sources_lab import AGENT, wait_for

SITE, SWITCH, SERVER = "b5-zapret-path", "zswitch", "zserver"
A, B = "zselected", "zcontrol"
ROOT = Path("/var/lib/debian-router-agent")
CLI = [AGENT, "zapret-path"]
CONFIG = lab.RELEASE / "zapret-config.sh"
WORK = Path("/run/zapret-fixture")
SAVED = ROOT/"zapret-path.json"
SCRIPT = str(Path(__file__).resolve())
LAN, WAN = "enp2s0", "enp1s0"
MAC = "02:00:00:00:09:02"
HOSTS = (lab.RELEASE/"zapret-assets/lists/list-google.txt").read_text().splitlines()[:2]
IP, OTHER = "192.0.2.2", "192.0.2.3"
GATE, VIA = "192.0.2.1", "198.51.100.1"
BASE = """table inet debian_router_edge {
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "enp2s0" oifname "enp1s0" counter accept
 }
 chain post { type nat hook postrouting priority srcnat; policy accept;
  oifname "enp1s0" ip saddr 192.0.2.0/24 masquerade
 }
}
"""


def candidate(profile="alt11"):
    rule = dict(id="selected", priority=1, zone="lan", source=IP, mac=MAC,
                destination=lab.TARGET, protocol="any", profile=profile)
    return dict(rule=rule, profile=profile)


def cli(*args, data=None, deny=False):
    p = sp.run(["ip", "netns", "exec", SITE, *CLI, *args], input=json.dumps(data),
               capture_output=True, text=True, timeout=16)
    if deny:
        assert p.returncode and not p.stdout, args[0]
        return
    assert not p.returncode, (args[0], p.stderr[:70])
    return json.loads(p.stdout) if p.stdout else None


def site(*args, **kw):
    return ns(SITE, *args, **kw)


def link(left, device, right, peer):
    ns(left, "ip", "link", "add", "name", device, "type", "veth", "peer", "name", peer, "netns", right)
    ns(left, "ip", "link", "set", "dev", device, "up")
    ns(right, "ip", "link", "set", "dev", peer, "up")


def setup():
    WORK.mkdir(mode=0o700)
    for name in (SITE, SWITCH, SERVER, A, B):
        run("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    link(SITE, LAN, SWITCH, "uplink")
    link(SITE, WAN, SERVER, "peer")
    ns(SWITCH, "ip", "link", "add", "name", "lan", "type", "bridge")
    ns(SWITCH, "ip", "link", "set", "lan", "up")
    ns(SWITCH, "ip", "link", "set", "uplink", "master", "lan")
    site("ip", "addr", "add", GATE+"/24", "dev", LAN)
    site("ip", "addr", "add", VIA+"/24", "dev", WAN)
    ns(SERVER, "ip", "addr", "add", lab.TARGET+"/24", "dev", "peer")
    for name, addr, mac in [(A, IP, MAC), (B, OTHER, MAC[:-1]+"3")]:
        link(SWITCH, name, name, "peer")
        ns(SWITCH, "ip", "link", "set", name, "master", "lan")
        ns(name, "ip", "link", "set", "peer", "address", mac)
        ns(name, "ip", "addr", "add", addr+"/24", "dev", "peer")
        ns(name, "ip", "route", "add", "default", "via", GATE)
    site("nft", "-f", "-", data=BASE)
    site("sysctl", "-qw", "net.ipv4.ip_forward=1")
    (WORK/"edge").write_text(site("nft", "-s", "list", "ruleset"))


def protected():
    assert not site("ip", "route", "show", "default")
    assert set(r["ifname"] for r in json.loads(site("ip", "-j", "link"))) == {"lo", LAN, WAN}
    assert [r["ifname"] for r in json.loads(site("ip", "-j", "-d", "link"))
            if r.get("linkinfo",{}).get("info_kind") == "veth"] == [LAN, WAN]
    assert (WORK/"edge").read_text() == site("nft", "-s", "list", "table", "inet", "debian_router_edge")


def queue():
    return site("sh", "-ec", """if [ -e /proc/net/netfilter/nfnetlink_queue ];then
        awk '$1==62232{print $2}' /proc/net/netfilter/nfnetlink_queue;fi""")


def clean():
    protected()
    assert not queue() and "b5_zap_path" not in site("nft", "list", "tables")


def fixture(profile):
    # Only the PID 1 sandbox with a private /etc may stage profile generations.
    assert os.getpid() == 1 and run("findmnt", "-no", "FSTYPE", lab.ROOT.parent) == "tmpfs"
    file = WORK/"exclude"
    file.write_text("^"+HOSTS[0]+"\n")
    run(CONFIG, "check", profile, file)
    gen = lab.ROOT / ("profile.Z1990001" if profile == "alt11" else "profile.Z1990002")
    gen.mkdir()
    (gen/"profile").write_text(profile+"\n")
    (gen/"exclude-hosts.txt").write_bytes(file.read_bytes())
    for item, mode in [(gen,0o710), (gen/"exclude-hosts.txt",0o640)]:
        os.chown(item, 0, 2147483647)
        item.chmod(mode)
    link = lab.ROOT / "next"
    link.symlink_to(gen)
    link.replace(lab.ROOT/"current")
    return gen


COOKIE = bytes.fromhex("2112a442")
BIND = b"\x00\x01\x00\x00" + COOKIE
SUCCESS = b"\x01\x01\x00\x0c" + COOKIE
MAPPED = b"\x00\x20\x00\x08\x00\x01"


def mapped(peer):
    raw = peer[1].to_bytes(2, "big") + socket.inet_aton(peer[0])
    return bytes(a ^ b for a, b in zip(raw, COOKIE[:2] + COOKIE))


def binding_server():
    assert os.path.samefile("/proc/self/ns/net", "/run/netns/" + SERVER)
    assert not run("ip", "route", "show", "default")
    assert set(r["ifname"] for r in json.loads(run("ip", "-j", "link"))) == {"lo", "peer"}
    # Only the empty Binding requests sent by this fixture.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((lab.TARGET, 19302))
        while True:
            data, peer = sock.recvfrom(2048)
            if len(data) == 20 and data.startswith(BIND):
                sock.sendto(SUCCESS + data[8:] + MAPPED + mapped(peer), peer)


def binding_request(port=0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind(("", port))
        sock.connect((lab.TARGET, 19302))
        transaction = os.urandom(12)
        sock.send(BIND + transaction)
        reply = sock.recv(2048)
        assert len(reply) == 32 and reply[:26] == SUCCESS + transaction + MAPPED
        assert reply[28:] == mapped((VIA, 0))[2:]
        assert reply[26:28] != COOKIE[:2]


def servers(stack):
    key, cert = WORK/"key", WORK/"cert"
    sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=lab.test", "-addext",
            "subjectAltName="+",".join("DNS:"+h for h in HOSTS)], check=True, stderr=sp.DEVNULL)
    web = spawn(stack, SERVER, "openssl", "s_server", "-accept", lab.TARGET+":443",
                "-cert", cert, "-key", key, "-www", "-quiet")
    udp = spawn(stack, SERVER, sys.executable, "-B", SCRIPT, "binding-server")
    dns = spawn(stack, SITE, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts",
                "--no-resolv", "--bind-interfaces", "--interface=lo", "--address=/router.test/192.0.2.1",
                "--pid-file=", "--log-facility=/dev/null")
    time.sleep(.45)
    assert all(p.poll() is None for p in (web, udp, dns))


def request(kind):
    if kind == "dns":
        name = b"\x06router\x04test\x00"
        data = bytes.fromhex("002101000001000000000000")+name+bytes.fromhex("00010001")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.sendto(data, ("127.0.0.1",53))
            assert sock.recv(512).endswith(socket.inet_aton(GATE))
    elif kind.startswith("binding-"):
        binding_request(int(kind.removeprefix("binding-")))
    elif kind == "udp":
        binding_request()
    else:
        context = ssl.create_default_context(cafile=WORK/"cert")
        with socket.create_connection((lab.TARGET,443), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=HOSTS[int(kind)]) as client:
                client.sendall(b"GET / HTTP/1.0\r\n\r\n")
                assert b"200 ok" in client.recv(4096).lower()
    print("ok")


def probe(client, kind, expect=True):
    r = sp.run(["ip", "netns", "exec", client, sys.executable, "-B", SCRIPT, "request", kind],
               text=True, capture_output=True, timeout=7)
    assert (r.returncode==0 and r.stdout.strip()=="ok") == expect, (client, kind, expect)
    if not expect:
        assert "TimeoutError" in r.stderr


def sample(client, kind):
    proto, port = ("udp",19302) if kind=="udp" else ("tcp",443)
    print(lab.measure(lambda: probe(client,kind), proto,port))

def matrix(mode):
    protected()
    before = cli("status")
    active = mode in ("alt11","alt11-tcp")
    assert before["ready"] == active and before["delivery"] == "unknown", (mode, list(before.keys()), before.get("owned"))
    assert bool(queue()) == active
    for client, kind in [(A,"0"),(A,"1"),(A,"udp"),(B,"1"),(B,"udp")]:
        prior = cli("status").get("packets",0)
        denied = client==A and (mode=="lost" or kind=="udp" and mode=="alt11-tcp")
        if denied:
            probe(client,kind,False)
        else:
            report = site(sys.executable,"-B",SCRIPT,"measure",client,kind)
            print(client,kind,report.splitlines()[0])
            assert (int(report.splitlines()[-1]) > 0) == (active and client==A and kind!="0"), (client,kind)
        diff = cli("status").get("packets",0) - prior
        assert (diff>0) == (active and client==A and not denied), (client, kind, diff)
    probe(SITE, "dns")
    now=cli("status")
    print("PASS application, capture, exception, queue and local DNS", mode, now.get("packets",0), flush=True)


def confirm(profile):
    data = candidate(profile)
    clean()
    initial = run(CONFIG, "show")
    for change in (dict(source="*"),dict(destination="192.0.2.0/24"),dict(mac=""),dict(port=53)):
        cli("preview",data=dict(data, rule=dict(data["rule"], **change)), deny=True)
    rev = cli("preview",data=data)["revision"]
    assert not SAVED.exists()
    assert initial == run(CONFIG,"show")
    cli("confirm","0"*64,data=data,deny=True)
    clean()
    cli("confirm",rev,data=data)
    raw = SAVED.read_bytes()
    cli("confirm",rev,data=data)
    assert SAVED.stat().st_mode&0o777==0o600 and raw==SAVED.read_bytes()
    assert not cli("status")["ready"]
    return rev


def start(stack):
    proc=spawn(stack,SITE,*CLI,"run")
    def ready():
        assert proc.poll() is None
        return cli("status")["ready"]
    wait_for(ready)
    return proc


def stop(proc):
    proc.terminate()
    assert proc.wait(6)==0
    clean()


def interrupted(data, rev):
    with sp.Popen(["ip","netns","exec",SITE,*CLI,"confirm",rev],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE) as proc:
        proc.stdin.write(b"{")
        proc.stdin.flush()
        time.sleep(.25)
        assert proc.poll() is None
        proc.kill()
        proc.wait(4)
    assert not SAVED.exists()
    partial=ROOT/".zapret-path-fixture"
    partial.write_bytes(b"{")
    assert not cli("status")["confirmed"]
    cli("confirm",rev,data=data)
    assert cli("status")["confirmed"]
    partial.unlink()
    cli("release",rev)
    clean()
    print("PASS interrupted input, incomplete staging, confirmed replay and release")


def forecast(request=None):
    for profile in ["alt11","alt11-tcp"]:
        r=candidate(profile)["rule"]
        for src,proto,port,reason in [(IP,"tcp",443,"selected"),(OTHER,"tcp",443,"no_match"),
                                        (IP,"udp",19302,"selected" if profile=="alt11" else "unsupported_path"),
                                        (IP,"tcp",53,"unsupported_path")]:
            x=dict(rules=[r], packet=dict(zone="lan",source=src,mac=MAC if src==IP else MAC[:-1]+"3",
                   destination=lab.TARGET,protocol=proto,port=port),profiles=[
                   dict(id=profile,kind="zapret",engine=profile,ready=True,ipv6=False)],
                   local=[],forwarding=True,routes=[],guards=[],occupied=[])
            d=json.loads(run(AGENT,"path-simulate",data=json.dumps(x)))
            assert d["valid"] and d["reason"]==reason
            if reason=="selected":
                assert d["rule"]=="selected" and d["target"]==profile
            if request:
                assert d==request("/api/network/path/simulate",200,"POST",x)
    print("PASS eight policy predictions", "API and agent" if request else "agent")


def api():
    from regression_lab import authenticated, guard
    guard()
    q=authenticated()
    try:
        forecast(q)
    finally:
        q("/api/auth/session",204,"DELETE")


def restart_samples(stack, proc):
    # Fresh sockets after owner loss. Count one reply with the matching
    # transaction per request, independently of extra datagrams on the link.
    for cycle in range(5):
        owner = int(queue())
        assert owner > 1 and f"PPid:\t{proc.pid}\n" in Path(f"/proc/{owner}/status").read_text()
        os.kill(owner, 9)
        wait_for(lambda: not queue() and not cli("status")["ready"])
        probe(A, "udp", False)
        probe(B, "udp")
        stop(proc)
        proc = start(stack)
        before = cli("status")
        assert before["owned"] and before["ready"]
        for index in range(20):
            probe(A, "binding-" + str(42000 + 20 * cycle + index))
        now = cli("status")
        assert now["ready"] and now["packets"] - before["packets"] == 20
        probe(B, "udp")
        assert now["packets"] == cli("status")["packets"]
        probe(SITE, "dns")
        print("PASS Binding cycle", cycle + 1, "selected 20/20 control 2/2 lost 0/1 queue +20", flush=True)
    return proc


def exercise(stack):
    assert os.getpid()==1 and run("findmnt","-no","PROPAGATION","/")=="private"
    assert [l["ifname"] for l in json.loads(run("ip","-j","link"))]==["lo"]
    run("mount","-t","sysfs","-o","ro,nosuid,nodev,noexec","sysfs","/sys")
    assert os.listdir("/sys/class/net")==["lo"]
    for directory in (Path("/run"),ROOT,lab.ROOT.parent):
        assert directory.resolve(strict=True)==directory
        run("mount","-t","tmpfs","-o","mode=0711,nosuid,nodev,noexec,size=8m","tmpfs",directory)
        assert not os.listdir(directory)
    Path("/run/lock").mkdir()
    Path("/run/lock/debian-router-install.lock").touch(mode=0o600)
    setup()
    servers(stack)
    gen = fixture("alt11")
    initial = run(CONFIG,"show")
    forecast()
    matrix("off")
    data=candidate()
    rev=cli("preview",data=data)["revision"]
    interrupted(data,rev)
    rev=confirm("alt11")
    # Occupied by a different supervisor. It must not be stopped or adopted.
    worker=sp.Popen(["ip","netns","exec",SITE,lab.RELEASE/"zapret-alt11.sh",lab.RELEASE/"zapret-assets"],
                    stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    stack.callback(worker.kill)
    wait_for(lambda:queue()==str(worker.pid))
    cli("run",deny=True)
    assert queue()==str(worker.pid) and not cli("status")["ready"]
    worker.terminate()
    worker.wait(5)
    clean()
    proc=start(stack)
    matrix("alt11")
    cli("run",deny=True)
    cli("release",rev,deny=True)
    owner=int(queue())
    assert owner>1 and f"PPid:\t{proc.pid}\n" in Path(f"/proc/{owner}/status").read_text()
    os.kill(owner,9)
    wait_for(lambda:not queue() and not cli("status")["ready"])
    matrix("lost")
    stop(proc)
    assert cli("status")["confirmed"]
    proc=start(stack)
    matrix("alt11")
    proc = restart_samples(stack, proc)
    # Switching a generation cannot silently change effective exclusions.
    fixture("alt11-tcp")
    wait_for(lambda:not queue() and not cli("status")["current"])
    probe(A,"1",False)
    probe(B,"1")
    stop(proc)
    cli("run",deny=True)
    cli("release",rev)
    clean()
    rev=confirm("alt11-tcp")
    proc=start(stack)
    matrix("alt11-tcp")
    stop(proc)
    cli("release",rev)
    assert not SAVED.exists()
    temp=lab.ROOT/"restore"
    temp.symlink_to(gen)
    temp.replace(lab.ROOT/"current")
    assert run(CONFIG,"show")==initial
    matrix("off")
    print("PASS isolated return to independent profile",flush=True)


def main():
    assert os.geteuid()==0 and __debug__
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    args=sys.argv[1:]
    if not args:
        assert os.getpid()!=1
        sp.run(["unshare","--net","--mount","--pid","--fork","--kill-child","--mount-proc",
                "--propagation","private",sys.executable,"-Bu",SCRIPT,"child"],timeout=190,check=True)
    elif args==["binding-server"]:
        binding_server()
    elif args==["api"]:
        api()
    elif args==["child"]:
        with ExitStack() as stack:
            exercise(stack)
    elif len(args)==2 and args[0]=="request":
        request(args[1])
    elif len(args)==3 and args[0]=="measure":
        sample(*args[1:])
    else:
        raise SystemExit(2)


if __name__=="__main__":
    main()
