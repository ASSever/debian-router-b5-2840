"""Normal API, Unix socket, agent, systemd worker and kernel in the release VM."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import shutil
import sys
import time

from tun_lab import run, ns, spawn
from transparent_lab import AGENT, LAN, WAN, LAB, CLIENT, packet
from wireguard_client_lab import CLIENT6, INSIDE, TARGETS, ROOT, setup
from wireguard_api_lab import Session, compare, STATE, HOLD, check_server

PRIVATE = Path("/var/lib/stage67-private")
LOCAL = Path("/var/lib/debian-router-b5-2840")


def interrupt_start(a):
    # This private unit gets its own view of ip. The router and installed
    # services always keep the real binary. Pause after applying nft rules.
    with tempfile.TemporaryDirectory(prefix="wg-test-", dir="/opt") as tmp:
        folder = Path(tmp)
        ip = folder / "real-ip"
        shutil.copyfile("/usr/sbin/ip", ip)
        ip.chmod(0o700)
        shim = folder / "ip"
        shim.write_text(f"""#!/bin/sh
if [ "$*" = "link set b5wgc up" ]; then
    touch {tmp}/paused
    sleep 2.5
fi
exec {ip} "$@"
""")
        shim.chmod(0o700)
        cmd = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect",
               "-p", "RuntimeMaxSec=2", "-p", "TimeoutStopSec=18", "-p", "KillMode=mixed",
               "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
               "-p", "PrivateTmp=yes", "-p", "LimitCORE=0", "-p", "UMask=0077",
               "-p", "CapabilityBoundingSet=CAP_NET_ADMIN",
               "-p", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
               "-p", f"BindReadOnlyPaths={shim}:{Path('/usr/sbin/ip').resolve()}",
               "-p", f"ReadWritePaths={tmp} /var/lib/debian-router-agent /run/lock",
               AGENT, "vpn-worker"]
        req = dict(operation="vpn-control", vpn=dict(action="client-enable", revision=a.status()["revision"]))
        result = sp.run(cmd, input=json.dumps(req).encode() + b"\n", capture_output=True, timeout=25)
        assert (folder / "paused").exists(), ("phase", result.returncode, len(result.stdout), len(result.stderr))
        assert result.returncode != 0 or json.loads(result.stdout)["error"] == "vpn_unavailable"
        stopped = a.status()
        compare(stopped)
        assert not stopped["client"]["active"] and stopped["client"]["kill_switch"] == "blocked"
        assert not Path("/sys/class/net/b5wgc").exists()
        assert "b5_vpn_client" not in run("nft", "list", "tables")
        assert packet(CLIENT, TARGETS[0], "udp", 9108) == "blocked"
        print("PASS service timeout after nft apply, link and rules removed, deny retained")


def installed_cycle():
    assert __debug__ and os.geteuid() == 0
    assert socket.gethostname() == "b5-step96" and run("systemd-detect-virt") == "kvm"
    user = PRIVATE / "fixture-admin"
    assert not user.is_symlink() and user.stat().st_uid == 0 and not user.stat().st_mode & 0o077
    password = user.read_text()
    hidden = [password]
    for path in (ROOT, STATE / "vpn", STATE / "vpn-startup.json", HOLD):
        assert not os.path.lexists(path)
    a, b = [Session(LOCAL, hidden) for _ in range(2)]
    with ExitStack() as stack:
        for browser in (a, b):
            browser.login(password)
            stack.callback(browser.logout)
        state = a.status()
        compare(state)
        config, keys = setup(stack)
        hidden.extend(k.decode() for k in keys)
        mac = json.loads(run("ip", "-n", LAN, "-j", "link", "show", "peer"))[0]["address"]
        sel = dict(ipv4=CLIENT, ipv6=CLIENT6, mac=mac, mode="kill")
        spawn(stack, WAN, sys.executable, "-B", str(Path(__file__).with_name("wireguard_client_lab.py")), "dns")
        for addr in TARGETS:
            cidr = addr+("/128" if ":" in addr else "/32")
            ns(WAN, "ip", "addr", "add", cidr, "dev", "lo")
            stack.callback(ns, WAN, "ip", "addr", "del", cidr, "dev", "lo")
            for proto in ("tcp", "udp"):
                spawn(stack, WAN, sys.executable, "-B", LAB, "echo", addr, proto, "9108")
        args = dict(config=config, selection=sel)
        stale = b.prepare("client-import", **args)
        compare(a.change("client-import", **args))
        b.apply(stale, 409)
        interrupt_start(a)
        active = a.change("client-enable")
        compare(active)
        assert a.probe(active) == "ok"
        for src, dst, expected in zip((CLIENT, CLIENT6), TARGETS, INSIDE):
            for proto in ("tcp", "udp"):
                assert packet(src, dst, proto, 9108) == expected
        auto = a.change("client-auto")
        assert auto["startup"]["mode"] == "auto"
        compare(auto)
        stopped = a.change("client-disable")
        assert stopped["client"]["kill_switch"] == "blocked" and stopped["startup"]["mode"] == "off"
        compare(stopped)
        compare(a.change("client-unprotect", confirm_direct=True))
        assert a.change("client-rollback")["client"]["revision"] == "initial"
        print("PASS installed API through service socket, role checks and systemd, client DNS and both families")
        check_server(stack, a, b)
        compare(a.status())
    for item in (ROOT, STATE / "vpn", STATE / "vpn-startup.json"):
        assert not item.is_symlink() and item.stat().st_uid == 0
        item.rename(Path("/root") / ("test-api-" + str(os.getpid()) + "-" + item.name))
    print("PASS inactive test stores retired, API logged out")


if __name__ == "__main__":
    installed_cycle()
