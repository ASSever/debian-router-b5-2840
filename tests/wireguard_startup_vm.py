"""KVM only: real agent recovery during dependency restarts on stage67."""
import json
import os
from pathlib import Path
import socket
import time
from contextlib import ExitStack
from wireguard_startup_lab import startup, report, INTENT, GUARD, STATE
from wireguard_client_lab import change as client_change, status, setup, CLIENT6
from wireguard_psk_lab import DNS
from tun_lab import run, ns, spawn
from transparent_lab import LAN, WAN, CLIENT
import wireguard_lab as srv


def when_free(action, *args, **kw):
    # The independent forwarding gate can briefly own the guard lock.
    # Only vpn_busy is returned before any write, never retry a failed probe.
    for attempt in range(8):
        try:
            return action(*args, **kw)
        except AssertionError as err:
            if not isinstance(err.args[0], tuple) or err.args[0][1] != b"vpn_busy\n" or attempt == 7:
                raise
            time.sleep(.2)


def change(*args, **kw):
    return when_free(client_change, *args, **kw)


def restart(active):
    before = run("systemctl", "show", "-P", "MainPID", "debian-router-agent")
    since = int(time.time())
    run("systemctl", "restart", "debian-router-agent", "debian-router-api")
    assert before != run("systemctl", "show", "-P", "MainPID", "debian-router-agent")
    if active:
        for _ in range(90):
            lines = run("journalctl", "--since", "@"+str(since), "-u", "debian-router-agent",
                        "-o", "cat", "--no-pager")
            if "WireGuard startup:" in lines:
                assert "WireGuard startup: reconciled" in lines
                break
            time.sleep(.5)
        else:
            raise AssertionError("startup timeout")
    time.sleep(3)


def late_wan(index):
    """Hide only the test peer beyond the complete initial retry budget."""
    route = ("unreachable", "100.76.10.1/32", "metric", "191")
    run("ip", "-4", "route", "add", *route)
    try:
        run("systemctl", "restart", "debian-router-agent", "debian-router-api")
        pid = run("systemctl", "show", "-P", "MainPID", "debian-router-agent")
        for _ in range(90):
            lines = run("journalctl", "-b", "_PID="+pid, "-o", "cat", "--no-pager")
            if "wan_route_unavailable after 5 attempts" in lines:
                break
            time.sleep(.5)
        else:
            raise AssertionError("WAN retry budget")
        assert startup("status")["reason"] == "wan_route_unavailable"
        assert when_free(status)["kill_switch"] == "blocked"
    finally:
        run("ip", "-4", "route", "del", *route)
    for _ in range(40):
        lines = run("journalctl", "-b", "_PID="+pid, "-o", "cat", "--no-pager")
        if "WireGuard startup: reconciled" in lines:
            break
        time.sleep(.5)
    else:
        raise AssertionError("no event on WAN recovery")
    assert index == Path("/sys/class/net/b5wgc/ifindex").read_bytes()
    report("auto", "client")
    assert change("probe")["probe"] == "ok"
    print("PASS automatic recheck after WAN route returns beyond five attempts")
    run("networkctl", "reconfigure", "enp1s0")
    time.sleep(10)
    report("auto", "client")
    assert index == Path("/sys/class/net/b5wgc/ifindex").read_bytes()
    assert change("probe")["probe"] == "ok"
    print("PASS networkd reconfiguration with live client and guard")


def scenario(role, stack):
    client = role == "client"
    directory = STATE/("vpn-client" if client else "vpn")
    assert not directory.exists() and not INTENT.exists() and not GUARD.exists()
    assert report("off")["revision"] == "initial"
    if client:
        mac = json.loads(run("ip", "-n", LAN, "-j", "link", "show", "peer"))[0]["address"]
        config, _ = setup(stack)
        spawn(stack, WAN, "python3", "-B", DNS, "dns")
        change("import", config=config, selection=dict(ipv4=CLIENT, ipv6=CLIENT6, mac=mac, mode="kill"))
        live = change("enable")
    else:
        when_free(srv.change, "configure", server=srv.SERVER)
        srv.change("add", peer=srv.ONE)
        peer = srv.change("export", name="one", confirm_secret=True, raw=True)
        live = srv.change("enable")
        srv.wire(stack, "test191b", peer)
    report("once", role)
    startup(role+"-auto", "initial", live["revision"])
    name = "b5wgc" if client else "b5wgs"
    idx = Path("/sys/class/net", name, "ifindex").read_bytes()
    for iteration in range(2):
        restart(True)
        report("auto", role)
        assert idx == Path("/sys/class/net", name, "ifindex").read_bytes()
        if client:
            assert change("probe")["probe"] == "ok"
        else:
            srv.reconnect("test191b", peer)
            srv.ping("test191b", CLIENT, True)
            srv.ping("test191b", "192.0.2.1", False)
        print("PASS agent restart", role, iteration+1, "same interface and traffic")
    if client:
        late_wan(idx)
        change("disable")
    else:
        srv.change("disable")
    time.sleep(1)
    restart(False)
    report("off")
    if client:
        assert when_free(status)["kill_switch"] == "blocked"
        assert change("unprotect", confirm_direct=True)["kill_switch"] == "off"
    assert not GUARD.exists()
    assert not Path("/sys/class/net", name).exists()
    assert INTENT.stat().st_uid == 0 and not INTENT.is_symlink()
    INTENT.unlink()
    assert not directory.is_symlink() and directory.stat().st_uid == 0
    directory.rename(Path("/root")/("test191-"+role+"-"+str(os.getpid())))
    print("PASS agent restart after manual stop", role)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0 and socket.gethostname() == "b5-step96"
    assert run("systemd-detect-virt") == "kvm"
    os.umask(0o077)
    for mode in ("client", "server"):
        with ExitStack() as stack:
            scenario(mode, stack)
