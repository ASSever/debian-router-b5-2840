"""Interrupt activation and recycle kernel interface identities in a disposable KVM."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import resource
import socket
import subprocess as sp
import sys

from tun_lab import run, ns
from transparent_lab import AGENT, LAN, LAB, CLIENT
from wireguard_client_lab import change, status, TARGETS, INSIDE
from wireguard_profiles import fingerprint
from wireguard_lab import call
from wireguard_psk_lab import topology, sandbox, key_pair, baseline, SELECTED, traffic


def recycle():
    index = str(json.loads(run("ip", "-j", "link", "show", "b5wgc"))[0]["ifindex"])
    run("ip", "link", "del", "b5wgc")
    assert status()["stale"]
    traffic(["blocked", "blocked"])
    for name in ("other", "b5wgc"):
        run("ip", "link", "add", name, "index", index, "type", "dummy")
        run("ip", "link", "set", name, "up")
        run("ip", "-4", "route", "add", "default", "dev", name, "table", "24160")
        assert status()["stale"]
        change("unprotect", confirm_direct=True, reject=True)
        run("nft", "-f", "-", data=f"""table inet audit_guard {{
 chain before {{
  type filter hook forward priority -21; policy accept;
  oifname "{name}" udp dport 9108 counter
 }}
 chain after {{
  type filter hook forward priority -19; policy accept;
  oifname "{name}" udp dport 9108 counter
 }}
}}
""")
        assert ns(LAN, sys.executable, "-B", LAB, "probe", TARGETS[0], "udp", "9108", CLIENT) == "blocked"
        counters = run("nft", "list", "table", "inet", "audit_guard")
        assert re.findall(r"counter packets (\d+)", counters) == ["1", "0"]
        run("nft", "delete", "table", "inet", "audit_guard")
        run("ip", "link", "del", name)
    print("PASS recycled ifindex and same-name non-tunnel blocked in kernel before edge")


def boot_checks(first):
    policy = Path("/var/lib/debian-router-agent/vpn-guard.json")
    root = policy.parent / "vpn-client"
    assert policy.stat().st_mode & 0o777 == 0o600
    initial = policy.read_bytes()
    assert json.loads(initial)["policy"]["client"] == SELECTED

    def gate(mode="verify", failed=False):
        result = sp.run([AGENT, "vpn-guard", mode], capture_output=True, timeout=16)
        assert bool(result.returncode) == failed, (mode, result.returncode)
        return result.stdout.strip()

    # A read-only check must not even recreate the optional runtime lock.
    lock = Path("/run/lock/debian-router-vpn-guard.lock")
    lock.unlink()
    before = fingerprint(), policy.stat().st_mtime_ns, run("nft", "-s", "list", "ruleset")
    assert gate() == b"waiting" and not lock.exists()
    assert before == (fingerprint(), policy.stat().st_mtime_ns, run("nft", "-s", "list", "ruleset"))
    assert policy.read_bytes() == initial
    # A previous release may have left a live table without a policy.
    policy.unlink()
    assert gate(failed=True) == b"error" and status()["stale"]
    assert gate("apply") == b"waiting" and policy.read_bytes() == initial
    # Crash after committing the selector, before installing its table.
    # Isolate all transit at the link throughout the synthetic reset.
    lan = json.loads(initial)["policy"]["lan"]
    run("ip", "link", "set", lan, "down")
    run("nft", "delete", "table", "inet", "b5_wireguard_guard")
    root.rename(root.with_name("profile-offline"))
    assert gate(failed=True) == b"error"
    assert gate("apply") == gate() == b"waiting"
    run("ip", "link", "set", lan, "up")
    if "2001:db8:64:1::1/64" not in run("ip", "-6", "addr", "show", "dev", lan):
        run("ip", "addr", "add", "2001:db8:64:1::1/64", "dev", lan, "nodad")
    root.with_name("profile-offline").rename(root)
    assert status()["kill_switch"] == "blocked"
    call("client-unprotect", revision=first["revision"], confirm_direct=True, reject=True)
    # No usable selector and no live table. Restore with WAN available
    # and keep the client isolated until the fallback is installed.
    run("ip", "link", "set", lan, "down")
    run("nft", "delete", "table", "inet", "b5_wireguard_guard")
    policy.write_bytes(initial[:24])
    assert gate("apply") == b"error"
    assert gate(failed=True) == b"error" and status()["stale"]
    assert "policy drop;" in run("nft", "list", "table", "inet", "b5_wireguard_hold")
    run("ip", "link", "set", lan, "up")
    if "2001:db8:64:1::1/64" not in run("ip", "-6", "addr", "show", "dev", lan):
        run("ip", "addr", "add", "2001:db8:64:1::1/64", "dev", lan, "nodad")
    run("ip", "route", "del", "192.0.2.0/24", "dev", lan)
    assert "via 100.76.10.1" in run("ip", "route", "get", CLIENT)
    assert sp.run(["ip", "netns", "exec", LAN, "ping", "-c1", "-W1", "192.0.2.1"],
                  capture_output=True, timeout=4).returncode == 1
    for port in ("53", "8080"):
        ns(LAN, sys.executable, "-B", LAB, "probe", "192.0.2.1", "udp", port, CLIENT)
    held = run("nft", "list", "table", "inet", "b5_wireguard_hold")
    assert int(re.search(r"counter packets (\d+)", held)[1]) >= 3
    run("ip", "route", "add", "192.0.2.0/24", "dev", lan, "proto", "kernel",
        "scope", "link", "src", "192.0.2.1")
    assert ns(LAN, sys.executable, "-B", LAB, "probe", TARGETS[0], "udp", "9108", CLIENT) == "blocked"
    policy.write_bytes(initial)
    assert gate("apply") == gate() == b"waiting"
    assert "b5_wireguard_hold" not in run("nft", "list", "tables")
    assert status()["revision"] != first["revision"]
    print("PASS durable adoption, missing profile, partial arm, corrupt policy quarantine and repair")


def check(stack):
    _, cfg, _ = key_pair(stack)
    initial = status()
    prior = baseline()
    first = change("import", config=cfg, selection=SELECTED)
    path = "/proc/sys/net/ipv4/conf"
    run("mount", "--bind", path, path)
    run("mount", "-o", "remount,bind,ro", path)
    before = fingerprint()
    data = json.dumps(dict(action="client-enable", revision=first["revision"])).encode()
    failed = sp.run([AGENT, "vpn"], input=data, capture_output=True, timeout=12)
    assert failed.returncode and not failed.stdout and b"read-only file system" in failed.stderr
    assert fingerprint() == before
    assert status()["kill_switch"] == "blocked" and not status()["active"]
    assert prior[:-1] == baseline()[:-1] and "b5_vpn_client" not in baseline()[-1]
    traffic(["blocked", "blocked"])
    change("unprotect", reject=True)
    run("umount", path)
    boot_checks(status())
    assert change("enable")["kill_switch"] == "tunnel_only"
    assert change("probe")["probe"] == "ok"
    assert run(AGENT, "vpn-guard", "apply") == "ready"
    traffic(INSIDE)
    recycle()
    assert change("disable")["kill_switch"] == "blocked"
    assert change("enable")["active"]
    assert change("probe")["probe"] == "ok"
    traffic(INSIDE)
    assert change("disable")["kill_switch"] == "blocked"
    assert change("unprotect", confirm_direct=True) == first
    assert prior == baseline()
    assert run(AGENT, "vpn-guard", "verify") == "off"
    assert change("rollback") == initial
    print("PASS partial forwarding refusal, link loss, peer restored twice and explicit release")
    run("nft", "add", "table", "inet", "b5_wireguard_guard")
    assert status()["stale"] and status()["kill_switch"] == "unknown"
    change("unprotect", confirm_direct=True, reject=True)
    change("import", config=cfg, selection=SELECTED, reject=True)
    assert "table inet b5_wireguard_guard" in run("nft", "list", "tables")
    print("PASS foreign table preserved, import and release fail closed")


if __name__ == "__main__":
    if (not __debug__ or os.geteuid() or socket.gethostname() != "b5-step96"
            or run("systemd-detect-virt", "--vm") != "kvm" or Path("/sys/class/net/b5wgc").exists()):
        raise SystemExit("Require empty disposable KVM")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["--child"]:
        topology(sandbox())
        with ExitStack() as stack:
            check(stack)
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "--child"],
               timeout=90, check=True)
