#!/usr/bin/env python3
"""Exercise a linked LAN transition only in the dedicated disposable KVM.

Use the foundation_vm fixtures with an independent, continuous WAN observer.
Only reboot mode deliberately returns with a pending operation.
"""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import time
import copy
import hashlib
import json
import foundation_vm as x

MAC = "52:54:00:64:00:14"
NAME = "fixture.home.arpa"
DEST = "203.0.113.0/25"
UPLINK = "100.76.10.1"


def linked(base, prefix):
    r = x.subnet(base) if prefix == x.ALT else copy.deepcopy(base)
    r["apply_linked"] = True
    r["replace_profiles"] = True
    s = r["candidate"]["sections"]
    s["lan"].update(pool_start=prefix + ".110", pool_end=prefix + ".111")
    net = s["network"]
    ip = prefix + ".100"
    net["dns"].update(router_only=True, records=[dict(name=NAME, address=ip)])
    net["reservations"]["items"] = [dict(id="host-525400640014", mac=MAC, address=ip)]
    net["edge"].update(devices=[dict(zone="lan", mac=MAC, action="allow")],
                       forwards=[dict(protocol="tcp", wan_port=18065, lan_address=ip,
                                      lan_port=18066, sources=["100.76.10.2/32"])])
    net["routing"]["routes"] = [
        dict(destination=DEST, gateway=UPLINK, metric=73, interface="wan"),
        dict(destination="2001:db8:64:3::/64", gateway="2001:db8:64:2::2", metric=74, interface="wan")]
    net["routing"]["paths"] = [dict(priority=89, segment="lan", ip=ip, destination=DEST,
                                    protocol="tcp", path="alternate", gateway=UPLINK, fallback="block")]
    rule = dict(source_zone="lan", destination_zone="wan", family="ipv4", source_cidr=ip + "/32",
                protocol="tcp", first_port=18067, last_port=18067, action="", enabled=False)
    digest = hashlib.sha256(json.dumps(rule, separators=(",", ":")).encode()).hexdigest()[:32]
    rule.update(id="rule-" + digest + "-1", action="drop", enabled=True)
    s["rules"] = dict(mode="replace", destructive=True, items=[rule])
    return r

WAN = ["ip", "netns", "exec", "stage67-wan"]
STATE = Path("/var/lib/debian-router-agent")
BOOT = Path("/proc/sys/kernel/random/boot_id")
RECEIPT = x.PRIVATE / "linked-reboot"


def original():
    result = {}
    paths = [x.LAN, x.WAN, x.LAN.with_name("20-router-dhcp.hosts")]
    paths.extend(STATE / name for name in (
        "routing.json", "lan-dns-settings.json", "firewall-rules.json", "lan-dnsmasq.conf",
        "lan-nftables.conf", "firewall.nft", "installed-routes-4.json", "installed-routes-6.json"))
    for path in paths:
        assert not path.is_symlink()
        if path.exists():
            st = path.stat()
            assert path.is_file() and st.st_uid == 0 and st.st_nlink == 1
            result[path.name] = [hashlib.sha256(path.read_bytes()).hexdigest(), st.st_gid, st.st_mode & 0o7777]
    return result


@contextmanager
def listener(peer, port):
    cmd = ["python3", "-I", "-u", "-c", """
import socket, sys
with socket.create_server(("", int(sys.argv[1]))) as server:
    print("ready")
    while True:
        with server.accept()[0] as s:
            s.sendall(b"fixture")
""", str(port)]
    with sp.Popen(peer + cmd, stdout=sp.PIPE) as p:
        try:
            assert p.stdout.readline() == b"ready\n"
            yield
        finally:
            p.terminate()


def flow(peer, dst, port, allowed, source=""):
    x.run(*peer, "python3", "-I", "-c", """
import socket, sys
address, port, allowed, source = sys.argv[1:]
with socket.socket() as s:
    if source:
        s.bind((source, 0))
    s.settimeout(1.5)
    connected = s.connect_ex((address, int(port))) == 0
    assert connected == (allowed == "True")
    if connected:
        assert s.recv(64) == b"fixture"
""", dst, str(port), str(allowed), source)


def probes(prefix=x.BASE, active=False, lan="enp2s0", wan="enp1s0"):
    x.probe(prefix, device=lan, wan=wan)
    ip = prefix + ".100"
    for transport in ("+tcp", "+notcp"):
        result = x.run(*x.CLIENT, "dig", transport, "+short", "+tries=1", "+time=3", "@" + prefix + ".1", NAME)
        assert result == (ip.encode() if active else b"")
    with listener(WAN, 18067):
        flow(WAN, UPLINK, 18067, True)
        flow(x.CLIENT, UPLINK, 18067, not active)
    with listener(x.CLIENT, 18066):
        flow(x.CLIENT, ip, 18066, True)
        x.run(*WAN, "ip", "address", "add", "100.76.10.2/32", "dev", "peer")
        try:
            flow(WAN, "100.76.10.100", 18065, active, "100.76.10.2")
            flow(WAN, "100.76.10.100", 18065, False, UPLINK)
        finally:
            x.run(*WAN, "ip", "address", "del", "100.76.10.2/32", "dev", "peer")
    for args, dst, source, table, metric in [
            ("-4", "203.0.113.12", ip, "24224", 73),
            ("-6", "2001:db8:64:3::5", "2001:db8:64:1::100", "24226", 74)]:
        row, = json.loads(x.run("ip", "-j", args, "route", "get", "fibmatch", dst, "from", source, "iif", lan))
        assert row["dev"] == wan and row["table"] == table
        assert (row["metric"] == metric) == active
    print("PASS local name, DHCP renewal, routes v4/v6, outbound rule, restricted DNAT", active)


def projected(request):
    result = copy.deepcopy(request)
    del result["apply_linked"]
    del result["replace_profiles"]
    s = result["candidate"]["sections"]
    for collection in (s["rules"], s["network"]["reservations"]):
        collection.pop("destructive", None)
        collection.update(mode="merge")
    return result


def proof(prefix):
    return dict(gateway=prefix + ".1", trusted_https=True, client_verified=True)


def cycle(base):
    probes()
    first, second = linked(base, x.BASE), linked(base, x.ALT)
    key = x.start(second)
    probes(x.ALT, True)
    incomplete = proof(x.ALT)
    del incomplete["client_verified"]
    assert x.call("confirm", key, body=incomplete)["stage"] == "rolled-back"
    x.clean(key, base, "rolled-back")
    probes()
    key = x.start(first)
    probes(x.BASE, True)
    x.call("confirm", key, body=proof(x.BASE), prefix=x.readonly_units(), reject=True)
    assert x.ACTIVE.exists()
    assert x.call("recover", key)["stage"] == "confirmed"
    x.clean(key, projected(first), "confirmed")
    changed = copy.deepcopy(second)
    del changed["replace_profiles"]
    x.call("preview", body=changed, reject=True)
    key = x.start(second)
    probes(x.ALT, True)
    assert x.call("confirm", key, body=proof(x.ALT))["stage"] == "confirmed"
    x.clean(key, projected(second), "confirmed")
    restore = copy.deepcopy(base)
    restore["apply_linked"] = True
    restore["replace_profiles"] = True
    s = restore["candidate"]["sections"]
    for collection in (s["rules"], s["network"]["reservations"]):
        collection.update(mode="replace", destructive=True)
    key = x.start(restore)
    probes()
    assert x.call("confirm", key, body=proof(x.BASE))["stage"] == "confirmed"
    x.clean(key, base, "confirmed")
    print("PASS existing reservation and policy moved in one decision, export restored")

def reject_conflicts(base, target):
    before = original()
    foreign = ["ip", "-4", "route"]
    args = [DEST, "via", UPLINK, "dev", "enp1s0", "metric", "73", "table", "24224", "proto", "static"]
    x.run(*foreign, "add", *args)
    try:
        x.call("preview", body=target, reject=True)
        assert DEST.encode() in x.run(*foreign, "show", "table", "24224")
    finally:
        x.run(*foreign, "del", *args)
    invalid = copy.deepcopy(target)
    invalid["candidate"]["sections"]["network"]["routing"]["paths"][0]["ip"] = x.BASE + ".100"
    x.call("preview", body=invalid, reject=True)
    invalid = copy.deepcopy(target)
    invalid["candidate"]["sections"]["network"]["dns"]["primary"] = x.ALT + ".1"
    x.call("preview", body=invalid, reject=True)
    x.call("preview", body=projected(target), reject=True)
    assert not x.ACTIVE.exists() and x.current() == base and original() == before
    print("PASS foreign route preserved, invalid path, local resolver loop, implicit group rejected")


def inject(base, target, failure):
    # The wrapper and its single-use trigger are confined to the VM's
    # private mount namespace. PID 1 and the recovery unit see the real tool.
    before = original()
    pre = x.call("preview", body=target)
    key = pre["id_prefix"] + secrets.token_hex(8)
    pattern = {"dns": "*/usr/sbin/dnsmasq*--pid-file=*",
               "policy": "*/usr/sbin/nft\\ -f\\ */firewall.nft.next",
               "kill": "*/usr/sbin/nft\\ -f\\ */lan-nftables.conf"}[failure]
    with tempfile.TemporaryDirectory(dir=x.PRIVATE, prefix="b5-fixture-") as directory:
        root = Path(directory)
        tool, real, mark = (root / name for name in ("wrapped", "real", "hit"))
        real.touch()
        tool.write_text(f"""#!/bin/sh
set -eu
case "$*" in
 {pattern})
  if [ ! -e '{mark}' ]; then
   test -s '{STATE}/firewall-rules.json'
   test -s '{STATE}/lan-dns-settings.json'
   grep -q '198.51.100.1/24' '{x.LAN}'
   : >'{mark}'
   {"kill -KILL $PPID" if failure == "kill" else ":"}
   exit 1
  fi ;;
esac
exec '{real}' "$@"
""")
        tool.chmod(0o700)
        prefix = ["unshare", "--mount", "--propagation", "private", "sh", "-ec",
                  'mount --bind /usr/bin/systemd-run "$1"; mount --bind "$2" /usr/bin/systemd-run; '
                  'shift 2; exec "$@"', "--", str(real), str(tool)]
        err = x.call("apply", key, pre["revision"], body=target, reject=True, prefix=prefix)
        assert mark.exists(), (failure, err[:110])
    if failure == "kill":
        assert x.ACTIVE.exists() and x.call("status", key)["stage"] == "applying"
        assert ("debian_router_move_" + key).encode() in x.run("nft", "list", "tables")
        assert x.call("cancel", key)["stage"] == "rolled-back"
    else:
        assert b"profile transition failed" in err, err[:110]
    x.clean(key, base, "rolled-back")
    assert original() == before
    probes()
    print("PASS injected failure, old files, permissions and client restored", failure)


def faults(base):
    target = linked(base, x.ALT)
    reject_conflicts(base, target)
    for name in ("policy", "dns", "kill"):
        inject(base, target, name)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=["cycle", "faults", "offline", "reboot", "check"])
    args = parser.parse_args()
    if not __debug__ or os.geteuid() or os.uname().nodename != "b5-step96" or x.run("systemd-detect-virt") != b"kvm":
        raise RuntimeError("disposable KVM only")
    assert (x.CURRENT / "VERSION").read_text().strip() == args.version
    assert not x.PRIVATE.is_symlink() and not x.PRIVATE.stat().st_uid and not x.PRIVATE.stat().st_mode & 0o077
    assert (x.PRIVATE / "fixture-admin").is_file()
    x.ORIGINAL_ACCESS = x.mixed_groups()
    if args.mode == "check":
        key, boot, base, before = json.loads(RECEIPT.read_bytes())
        assert BOOT.read_text() != boot
        x.clean(key, base, "rolled-back")
        assert original() == before
        assert json.loads((STATE / "firewall.json").read_bytes())["boot"] == BOOT.read_text().strip()
        probes()
        RECEIPT.unlink()
        print("PASS linked boot recovery")
        return
    assert not x.ACTIVE.exists() and not RECEIPT.exists()
    base = x.current()
    s = base["candidate"]["sections"]
    assert s["wan"]["mode"] == "dhcp" and s["lan"]["address"] == x.BASE + ".1/24"
    assert not s["network"]["reservations"]["items"] and not s["rules"]["items"]
    if args.mode == "cycle":
        return cycle(base)
    if args.mode == "faults":
        return faults(base)
    probes()
    before = original()
    key = x.start(linked(base, x.ALT))
    probes(x.ALT, True)
    if args.mode == "reboot":
        with RECEIPT.open("x") as f:
            json.dump([key, BOOT.read_text(), base, before], f)
        print("PASS prepared for guest reboot")
        return
    deadline = x.call("status", key)["deadline_us"] / 1e6
    x.run("systemctl", "stop", "debian-router-api", "debian-router-agent")
    while x.ACTIVE.exists() and time.monotonic() < deadline + 60:
        time.sleep(0.25)
    assert not x.ACTIVE.exists() and time.monotonic() >= deadline
    print("timer overhead", round(time.monotonic() - deadline, 2))
    x.clean(key, base, "rolled-back")
    assert original() == before
    x.run("systemctl", "start", "debian-router-agent", "debian-router-api")
    probes()
    print("PASS linked recovery independent of API and agent")


if __name__ == "__main__":
    main()
