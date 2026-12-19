"""Zapret acceptance on the two isolated release-VM segments."""
import os
from pathlib import Path
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

from tun_lab import run, ns, spawn
from transparent_lab import LAN, WAN

UNIT = "debian-router-zapret.service"
ROOT = Path("/etc/debian-router-b5-2840/zapret")
RELEASE = Path("/opt/debian-router-b5-2840/current")
TARGET = "198.51.100.11"


def capture(stack, iface, proto, port):
    cmd = ["tcpdump", "-i", iface, "-l", "-nn", "-s", "0", "dst", "host", TARGET,
           "and", proto, "dst", "port", str(port)]
    p = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    stack.callback(p.kill)
    for line in p.stderr:
        if "listening on" in line:
            break
    else:
        raise RuntimeError("tcpdump failed to start")
    return p


def measure(action, proto, port):
    with ExitStack() as stack:
        probes = [capture(stack, iface, proto, port) for iface in ("enp2s0", "enp1s0")]
        action()
        time.sleep(.35)
        sizes = []
        for p in probes:
            p.send_signal(signal.SIGINT)
            text, err = p.communicate(timeout=4)
            assert "0 packets dropped by kernel" in err
            sizes.append(sum(map(int, re.findall(r"length (\d+)", text))))
        assert min(sizes) > 0, sizes
        print(proto, "LAN and WAN payload bytes", *sizes, flush=True)
        return sizes[1] - sizes[0]


def check(request):
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    url = "/api/zapret/"
    def status():
        return request(url + "status")

    def change(action, code=200, **values):
        version = status()["revision"]
        result = request(url + action, code, "POST", {"revision": version, **values})
        if code == 200:
            assert result["revision"] == status()["revision"]
        return result

    # The guest management route is preferred for local traffic.
    assert not status()["compatible"]
    assert change("enable", 409)["error"] == "zapret_incompatible"
    assert not status()["active"]
    policy = ["pref", "24223", "fwmark", "0x40000000/0x40000000", "lookup", "24224"]
    with ExitStack() as cleanup:
        run("ip", "rule", "add", *policy)
        cleanup.callback(run, "ip", "rule", "del", *policy)
        exercise(status, change)


def exercise(status, change):
    first = status()
    assert first["compatible"] and not first["enabled"] and not first["active"]
    assert not ROOT.exists()
    assert first["profile"] == "alt11" and not first["exceptions"]
    assert not (ROOT/"current").exists()
    run("systemd-analyze", "verify", UNIT, "debian-router-agent.service")
    before = run("nft", "-s", "list", "ruleset")
    with ExitStack() as stack:
        hosts, https, udp = endpoints(stack)
        assert https(hosts[0]) == udp() == 0
        change("profile", 400, profile="alt11;false")
        change("exceptions", 400, exceptions=["--help"])
        change("enable", 400, command="false")
        assert status() == first
        print("PASS 104 disabled baseline and invalid inputs")
        try:
            active = change("enable")
            assert active["enabled"] and active["queued"] and active["active"]
            assert https(hosts[0]) > 0 and udp() > 0
            assert status()["packets"] > 0
            assert change("profile", 409, revision=first["revision"], profile="alt11-tcp")["error"] == "zapret_changed"
            assert change("profile", profile="alt11-tcp")["profile"] == "alt11-tcp"
            assert udp() == 0
            assert change("exceptions", exceptions=["^"+hosts[0]])["exceptions"] == ["^"+hosts[0]]
            assert https(hosts[0]) == 0 and https(hosts[1]) > 0
            assert not change("exceptions", clear=True)["exceptions"]
            assert https(hosts[0]) > 0
            print("PASS 104 ALT11, TCP only, HTTPS exclusions, UDP and queue counters")
            previous = os.readlink(ROOT/"current")
            drop = Path("/run/systemd/system")/(UNIT+".d")
            drop.mkdir(exist_ok=True)
            test = drop/"98-fixture.conf"
            assert not test.exists()
            test.write_text("[Service]\nExecStartPre=/usr/bin/grep -qx alt11-tcp " + str(ROOT/"current/profile") + "\n")
            try:
                run("systemctl", "daemon-reload")
                assert change("profile", 503, profile="alt11")["error"] == "zapret_rolled_back"
                assert previous == os.readlink(ROOT/"current")
                assert status()["active"] and https(hosts[1]) > 0
            finally:
                test.unlink()
                run("systemctl", "daemon-reload")
            assert change("profile", profile="alt11")["profile"] == "alt11"
            assert not change("disable")["enabled"]
            assert not status()["active"] and not status()["queued"]
            assert https(hosts[0]) == udp() == 0
            print("PASS 104 injected failure restored generation, disabled no interception")
        finally:
            run("systemctl", "disable", "--now", UNIT)
            if ROOT.exists():
                assert not ROOT.is_symlink() and ROOT.stat().st_uid == 0
                ROOT.rename(Path("/root")/("zapret-lab-"+str(os.getpid())))
        assert before == run("nft", "-s", "list", "ruleset")
        assert status() == first
        print("PASS 104 original configuration and ruleset")


def endpoints(stack):
    hosts = (RELEASE/"zapret-assets/lists/list-google.txt").read_text().splitlines()[:2]
    tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    key, cert = str(tmp/"key"), str(tmp/"cert")
    sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=lab.test", "-addext",
            "subjectAltName=" + ",".join("DNS:"+h for h in hosts)], check=True,
           stderr=sp.DEVNULL)
    run("ip", "-n", WAN, "addr", "add", TARGET+"/32", "dev", "lo")
    stack.callback(run, "ip", "-n", WAN, "addr", "del", TARGET+"/32", "dev", "lo")
    spawn(stack, WAN, "openssl", "s_server", "-accept", TARGET+":443",
          "-cert", cert, "-key", key, "-www", "-quiet")
    spawn(stack, WAN, sys.executable, str(Path(__file__).with_name("tun_lab.py")),
          "echo", TARGET, "udp", "19302")
    time.sleep(.5)

    def https(name, client=LAN):
        def fetch():
            ns(client, "curl", "--max-time", "5", "--noproxy", "*", "--cacert", cert,
               "-fsS", "--resolve", name+":443:"+TARGET, "https://"+name+"/")
        return measure(fetch, "tcp", 443)

    def udp():
        def send():
            ns(LAN, sys.executable, "-c", """import socket,os
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(bytes.fromhex("000100002112a442")+os.urandom(12),("198.51.100.11",19302))
assert s.recv(64)==b"100.76.10.100"
""")
        return measure(send, "udp", 19302)
    return hosts, https, udp
