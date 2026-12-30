#!/usr/bin/env python3
"""Exercise the installed IGD owner only in a private, time-limited test unit."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess as sp
import sys
import time
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))
import igd_lab as lab

A, B = "igd-a", "igd-b"
NS = lab.ROUTER
CLIENTS = {A: "192.0.2.10", B: "192.0.2.11"}
DEVICES = dict(zip(CLIENTS.values(), ["02:00:00:00:00:10", "02:00:00:00:00:11"]))
POLICY = {
    "devices": DEVICES,
    "forwards": [
        dict(protocol="tcp", wan_port=41000, lan_address=CLIENTS[B], lan_port=41001),
        dict(protocol="tcp", wan_port=40002, wan_end=40004, lan_address=CLIENTS[B], lan_port=41001),
        dict(protocol="tcp+udp", enabled=False, wan_port=40005, wan_end=40006,
             lan_address=CLIENTS[A], lan_port=40001),
    ],
}
ROOT = Path("/run/b5-igd")
PY = [sys.executable, "-IBu", str(HERE)]
WAN = "igd-wan"
run, require = lab.run, lab.require


def private():
    require(os.geteuid() == 0 and not os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
            and not os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt")
            and os.stat("/run").st_dev != os.stat("/proc/1/root/run").st_dev
            and socket.if_nameindex() == [(1, "lo")], "requires private network, mounts and /run")


def prepare():
    ROOT.mkdir(mode=0o700)
    # Do not let a second client use the first one's source address or MAC.
    rules = ['table bridge source_guard {', ' chain incoming {',
             '  type filter hook prerouting priority -200; policy accept;']
    for i, (ip, mac) in enumerate(DEVICES.items(), 1):
        rules += [f'  iifname "port{i}" ether saddr != {mac} drop',
                  f'  iifname "port{i}" arp saddr ether != {mac} drop',
                  f'  iifname "port{i}" arp saddr ip != {{ 0.0.0.0, {ip} }} drop',
                  f'  iifname "port{i}" ip saddr != {{ 0.0.0.0, {ip} }} drop']
    rules += [" }", "}", "insert rule ip fixture forward ct mark & 0x80000000 != 0 meta mark != 0x40000000 drop"]
    for i in range(3):
        rules.append('add rule ip fixture pre iifname "wan0" ip daddr 198.51.100.1 '
                     f'tcp dport {40002+i} dnat to 192.0.2.11:{41001+i}')
    for proto in ["tcp", "udp"]:
        rules.append('add rule ip fixture forward iifname "wan0" oifname "lan0" '
                     'ip saddr 198.51.100.2 ip daddr { 192.0.2.10, 192.0.2.11 } '
                     f'{proto} dport 40000-40009 ct status dnat accept')
    run("nft", "-f", "-", ns=NS, data="\n".join(rules) + "\n")


@contextlib.contextmanager
def clients():
    prepare()
    lease = ROOT / "leases"
    with lab.process("dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv",
                     "--no-hosts", "--bind-interfaces", "--interface=lan0", "--port=0",
                     "--dhcp-range=192.0.2.10,192.0.2.19,255.255.255.0,1h", "--no-ping",
                     "--dhcp-leasefile=" + str(lease),
                     *(f"--dhcp-host={mac},{ip}" for ip, mac in DEVICES.items())):
        for peer, addr in CLIENTS.items():
            run("busybox", "udhcpc", "-fqn", "-i", "eth0", "-T", "1", "-t", "5",
                "-s", "/bin/true", ns=peer)
            require(any(row.split()[1:3] == [DEVICES[addr], addr]
                        for row in lease.read_text().splitlines()), "DHCP " + peer)
            run("ip", "addr", "add", addr + "/24", "dev", "eth0", ns=peer)
            run("ip", "route", "add", "default", "via", lab.LAN, ns=peer)
            refresh(addr)
        require(lease.stat().st_uid == 0, "lease owner")
        with lab.process(*PY, "--peer", "static", ns=B), \
                lab.process(*PY, "--peer", "serve", A, ns=A), \
                lab.process(*PY, "--peer", "serve", B, ns=B):
            wan(41000, "static-ok")
            print("PASS isolated LAN: 2 DHCP leases, source guards, static WAN control")
            yield


def refresh(addr):
    # Force a new ARP exchange on the disposable bridge, not a stale match.
    run("ip", "neigh", "del", addr, "dev", "lan0", ns=NS, success=False)
    run("ping", "-c1", "-W1", addr, ns=NS)
    state = json.loads(run("ip", "-j", "neigh", "get", addr, "dev", "lan0", ns=NS).stdout)
    require(state[0]["state"] == ["REACHABLE"] and state[0]["lladdr"] == DEVICES[addr], "ARP")


def serve(peer):
    token = peer.encode()
    with selectors.DefaultSelector() as sel, socket.socket(type=socket.SOCK_DGRAM) as udp, \
            socket.create_server((CLIENTS[peer], 40001)) as tcp:
        udp.bind((CLIENTS[peer], 40001))
        sel.register(udp, selectors.EVENT_READ)
        sel.register(tcp, selectors.EVENT_READ)
        while True:
            for key, _ in sel.select():
                conn = key.fileobj
                if conn == udp:
                    data, addr = udp.recvfrom(8)
                    if data == b"check":
                        udp.sendto(token, addr)
                elif conn == tcp:
                    c, _ = tcp.accept()
                    c.settimeout(1)
                    sel.register(c, selectors.EVENT_READ)
                else:
                    try:
                        if conn.recv(8) == b"check":
                            conn.sendall(token)
                            continue
                    except OSError:
                        pass
                    sel.unregister(conn)
                    conn.close()


def exchange(sock):
    sock.sendall(b"check")
    return sock.recv(32).decode()


def traffic(proto, port, expected):
    try:
        if proto == "TCP":
            with socket.create_connection((lab.WAN, int(port)), timeout=0.65) as s:
                actual = s.recv(32).decode() if expected == "static-ok" else exchange(s)
        else:
            with socket.socket(type=socket.SOCK_DGRAM) as s:
                s.settimeout(0.65)
                s.connect((lab.WAN, int(port)))
                actual = exchange(s)
    except (TimeoutError, ConnectionRefusedError):
        actual = "closed"
    require(actual == expected, f"WAN {proto}/{port} expected {expected} got {actual}")


def mapping(peer, action, proto, port, target, internal, seconds, when):
    source = CLIENTS[peer]
    fields = [("RemoteHost", ""), ("ExternalPort", port), ("Protocol", proto)]
    if action == "AddPortMapping":
        fields.extend([("InternalPort", internal), ("InternalClient", target), ("Enabled", "1"),
                       ("PortMappingDescription", "test"), ("LeaseDuration", seconds)])
    args = "".join(f"<New{name}>{value}</New{name}>" for name, value in fields)
    data = ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            f'<u:{action} xmlns:u="{lab.SERVICE}">{args}</u:{action}></s:Body></s:Envelope>')
    c = http.client.HTTPConnection(lab.LAN, lab.PORT, timeout=4, source_address=(source, 0))
    c.connect()
    if float(when):
        delay = float(when) - time.monotonic()
        require(0 < delay < 2, "missed common start")
        time.sleep(delay)
    # A spoofed forwarding header must have no effect on socket ownership.
    c.request("POST", "/control", data, {"Content-Type": "text/xml", "X-Forwarded-For": CLIENTS[B],
                                         "SOAPAction": f'"{lab.SERVICE}#{action}"'})
    res = c.getresponse()
    xml = ET.fromstring(res.read(4096))
    c.close()
    if res.status == 200:
        require(xml.find(f".//{{{lab.SERVICE}}}{action}Response") is not None, "invalid response")
        print(0)
    else:
        require(res.status == 500, "status " + str(res.status))
        print(int(xml.findtext(".//{*}errorCode")))


def request(peer, port, proto="TCP", *, delete=False, target=None, internal=40001,
            seconds=30, want=0, when=0):
    args = [*PY, "--peer", "mapping", peer, "DeletePortMapping" if delete else "AddPortMapping",
            proto, str(port), target or CLIENTS[peer], str(internal), str(seconds), str(when)]
    if when:
        return sp.Popen(lab.command(*args, ns=peer), stdout=sp.PIPE, text=True)
    actual = run(*args, ns=peer).stdout.strip()
    require(actual == str(want), f"{peer} {port} {proto} delete={delete} expected {want} got {actual}")


def wan(port, expected, proto="TCP"):
    run(*PY, "--peer", "traffic", proto, str(port), expected, ns=WAN)


@contextlib.contextmanager
def owner(agent, policy=POLICY):
    p = sp.Popen(lab.command(agent, "igd-lease", "--report", ns=NS), stdin=sp.PIPE,
                 stdout=sp.PIPE, text=True, bufsize=1)
    try:
        p.stdin.write(json.dumps(policy))
        p.stdin.close()
        for _ in range(60):
            require(p.poll() is None, "owner failed")
            if ":49152 " in run("ss", "-lnt", ns=NS).stdout:
                break
            time.sleep(.05)
        else:
            raise RuntimeError("no HTTP listener")
        child = Path(f"/proc/{p.pid}/task")
        ids = " ".join(path.read_text() for path in child.glob("*/children")).split()
        workers = [pid for pid in ids if b"--worker" in Path(f"/proc/{pid}/cmdline").read_bytes()]
        require(len(workers) == 1 and len(ids) == 2, "HTTP worker and cleanup process")
        status = Path(f"/proc/{workers[0]}/status").read_text()
        require("Uid:\t65534\t65534\t65534\t65534" in status and
                "CapEff:\t0000000000000000" in status, "HTTP privilege")
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            require(p.wait(timeout=6) == 0, "owner stop")
        p.stdout.close()


def wait_for(name):
    for _ in range(250):
        if (ROOT / name).is_file():
            return
        time.sleep(.1)
    raise RuntimeError("observer timeout " + name)


def observe():
    private()
    wait_for("ready")
    with open("/run/netns/" + WAN, "rb", buffering=0) as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
    wan(41000, "static-ok")
    wan(40000, A)
    wan(40000, A, "UDP")
    with socket.create_connection((lab.WAN, 40000), timeout=1) as conn, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.connect((lab.WAN, 40000))
        udp.settimeout(1)
        require(exchange(conn) == A and exchange(udp) == A, "initial TCP and UDP")
        (ROOT / "seen").touch(exist_ok=False)
        wait_for("revoked")
        wan(40000, "closed")
        wan(40000, "closed", "UDP")
        for sock in (conn, udp):
            try:
                data = exchange(sock)
            except (TimeoutError, ConnectionResetError, ConnectionRefusedError):
                data = ""
            require(not data, "old flow survived")
    wan(41000, "static-ok")
    (ROOT / "done").touch(exist_ok=False)
    print("PASS independent WAN: TCP+UDP active, both closed to new and established flows, static OK")


def conflict():
    when = time.monotonic() + 0.75
    jobs = {peer: request(peer, 40009, when=when) for peer in CLIENTS}
    results = {peer: job.communicate(timeout=6)[0].strip() for peer, job in jobs.items()}
    require(sorted(results.values()) == ["0", "718"] and
            all(p.returncode == 0 for p in jobs.values()), "race " + str(results))
    winner = next(p for p, code in results.items() if code == "0")
    loser = B if winner == A else A
    request(loser, 40009, want=718)
    request(loser, 40009, delete=True, want=606)
    request(winner, 40009, internal=40000, want=718)
    wan(40009, winner)
    request(winner, 40009, delete=True)
    wan(40009, "closed")
    print("PASS common deadline: 1/2, foreign replace/delete denied, owner", winner)


def exercise(agent, external, expiry):
    baseline = lab.rules(NS)
    require(run(agent, "igd-lease", data=json.dumps(POLICY), success=False).returncode != 0,
            "wrong namespace")
    for policy in [dict(POLICY, forwards=[]), dict(POLICY, devices={}), dict(POLICY, extra=True)]:
        require(run(agent, "igd-lease", ns=NS, data=json.dumps(policy), success=False).returncode != 0,
                "unexpected launch")
    require(baseline == lab.rules(NS), "early refusal wrote rules")
    wan(40002, "static-ok")
    wan(40000, "closed")
    with owner(agent) as issuer:
        require(run(agent, "igd-lease", ns=NS, data=json.dumps(POLICY), success=False).returncode != 0,
                "second owner")
        for peer in [WAN, "igd-unknown"]:
            run(*PY, "--peer", "outside", peer, ns=peer)
        for peer in CLIENTS:
            run(*PY, "--peer", "description", peer, ns=peer)
        for port in [40002, 40003, 40004]:
            request(A, port, want=718)
        for port in [40005, 40006]:
            for proto in ["TCP", "UDP"]:
                request(A, port, proto, want=606)
        request(A, 40002, delete=True, want=606)
        wan(40002, "static-ok")
        request(A, 40002, "UDP")
        wan(40002, A, "UDP")
        request(A, 40002, "UDP", delete=True)
        for addr in [lab.LAN, lab.WAN, CLIENTS[B]]:
            request(A, 40000, target=addr, want=606)
        for port in [0, 22, 8443, 39999, 40010, 49152]:
            request(A, port, want=402)
            request(A, 40000, internal=port, want=402)
        for seconds in [0, 29, 601]:
            request(A, 40000, seconds=seconds, want=402)
        request(A, 40000, "SCTP", want=402)
        lease = ROOT / "leases"
        original = lease.read_bytes()
        try:
            lease.write_bytes(original.replace(DEVICES[CLIENTS[A]].encode(), b"02:00:00:00:00:33"))
            request(A, 40000, want=606)
        finally:
            lease.write_bytes(original)
        wan(40000, "closed")
        print("PASS legacy active / disabled / protocol / limits / source / changed DHCP / WAN denied")
        for addr in CLIENTS.values():
            refresh(addr)
        conflict()
        request(A, 40000)
        request(A, 40000, seconds=600)
        request(A, 40000, "UDP", seconds=60)
        request(A, 40001, want=501)
        for name in ("tcp_ports", "udp_ports"):
            data = run("nft", "-j", "list", "map", "ip", "b5_igd", name, ns=NS).stdout
            (entry,) = [row["map"] for row in json.loads(data)["nftables"] if "map" in row]
            ((key, target),) = entry["elem"]
            require(key["elem"]["val"] == 40000 and target["concat"] == [CLIENTS[A], 40001]
                    and 1 <= key["elem"]["expires"] <= 5, "renewal timeout " + name)
        # Consume the private pipe through the last successful change.
        snapshots = [json.loads(issuer.stdout.readline()) or [] for _ in range(7)]
        require([len(s) for s in snapshots] == [1, 0, 1, 0, 1, 1, 2], "registry evolution")
        for record in snapshots[-1]:
            require(record["Owner"] == DEVICES[CLIENTS[A]] and record["Source"] == CLIENTS[A]
                    and record["Target"] == CLIENTS[A] and record["WAN"] == "wan0"
                    and record["External"] == 40000 and record["Internal"] == 40001
                    and record["Issued"] < record["Expires"], "registry fields")
        require({g["Protocol"] for g in snapshots[-1]} == {"TCP", "UDP"}, "protocol ownership")
        print("PASS private registry matches both kernel entries and current DHCP owner")
        job = None
        if not external:
            job = sp.Popen([*PY, "--observe"])
        (ROOT / "ready").touch(exist_ok=False)
        wait_for("seen")
        request(A, 40000, delete=True)
        request(A, 40000, "UDP", delete=True)
        request(A, 40000, delete=True, want=714)
        require(len(json.loads(issuer.stdout.readline())) == 1 and not json.loads(issuer.stdout.readline()),
                "registry after delete")
        (ROOT / "revoked").touch(exist_ok=False)
        wait_for("done")
        if external:
            refresh(CLIENTS[A])
            (ROOT / "remote").touch(exist_ok=False)
            wait_for("wired")
            require(len(json.loads(issuer.stdout.readline())) == 1 and not json.loads(issuer.stdout.readline()),
                    "expected one external add and delete")
            wan(40001, "closed")
            print("PASS remote controller on isolated LAN, single successful lease and revoke")
        if job:
            require(job.wait(timeout=4) == 0, "observer")
        if expiry:
            request(A, 40008, seconds=120)
            request(B, 40007)
            start = time.monotonic()
            wan(40007, B)
            time.sleep(max(0, 27.5 - (time.monotonic() - start)))
            wan(40007, B)
            time.sleep(max(0, 30.3 - (time.monotonic() - start)))
            wan(40007, "closed")
            for addr in CLIENTS.values():
                refresh(addr)
            request(B, 40007, delete=True, want=714)
            elapsed = round(time.monotonic() - start, 2)
            wan(40008, A)
            request(A, 40008, delete=True)
            wan(40008, "closed")
            print("PASS independent expiry, second lease preserved, observation s", elapsed)
        wan(41000, "static-ok")
        request(A, 40008)
        wan(40008, A)
    wan(40008, "closed")
    wan(41000, "static-ok")
    wan(40002, "static-ok")
    require(baseline == lab.rules(NS), "static rules changed")
    print("PASS stop, new TCP closed, identical fixture and static control")


def owned_table():
    data = json.loads(run("nft", "-j", "-a", "list", "table", "ip", "b5_igd", ns=NS).stdout)
    (table,) = [row["table"] for row in data["nftables"] if "table" in row]
    require(table["family"] == "ip" and table["name"] == "b5_igd", "table owner")
    return str(table["handle"])


def interruptions(agent):
    require(run("systemd-detect-virt", "--vm", success=False).stdout.strip() == "kvm"
            and socket.gethostname().split(".")[0] == "b5-step96", "disposable VM only")
    baseline = lab.rules(NS)
    # No policy has been accepted yet.
    p = sp.Popen(lab.command(agent, "igd-lease", ns=NS), stdin=sp.PIPE)
    p.stdin.write(b'{"devices":')
    p.stdin.flush()
    time.sleep(.15)
    require(p.poll() is None, "interrupted policy")
    p.kill()
    p.wait(timeout=3)
    p.stdin.close()
    require(lab.rules(NS) == baseline, "partial policy wrote rules")
    # Simulate the issuer disappearing before it reads the new handle.
    startup = sp.run(lab.command(agent, "igd-lease", "--cleanup", ns=NS), input=b"",
                     stdout=sp.PIPE, check=True, timeout=6)
    require(len(startup.stdout) == 8 and lab.rules(NS) == baseline, "startup cleanup")
    with owner(agent):
        # The first command must roll back with a failure later in the same batch.
        before = lab.rules(NS)
        bad = run("nft", "-f", "-", ns=NS, success=False, data=(
            "add element ip b5_igd tcp_ports { 40000 timeout 30s : 192.0.2.10 . 40001 }\n"
            "flush map ip b5_igd missing_map\n"))
        require(bad.returncode != 0 and lab.rules(NS) == before, "partial map commit")
        wan(40000, "closed")
    with owner(agent) as p:
        handle = owned_table()
        refresh(CLIENTS[A])
        request(A, 40000)
        wan(40000, A)
        p.kill()
        p.wait(timeout=3)
        time.sleep(.3)
        require(":49152 " not in run("ss", "-lnt", ns=NS).stdout, "worker survived")
        for _ in range(50):
            if "table ip b5_igd" not in lab.rules(NS):
                break
            time.sleep(.1)
        wan(40000, "closed")
        wan(41000, "static-ok")
        require("table ip b5_igd" not in lab.rules(NS), "cleanup failed for " + handle)
    require(lab.rules(NS) == baseline, "post-crash cleanup")
    print("PASS VM interrupted policy, failed atomic batch, owner crash, finite timeout, static OK")


def description(peer):
    reply, sender = lab.search(CLIENTS[peer])
    require(reply and sender == (lab.LAN, 1900), "LAN discovery")
    code, body = lab.request(lab.LAN, "/wan.xml")
    require(code == 200 and [x.text for x in ET.fromstring(body).findall(".//{*}action/{*}name")] ==
            ["GetExternalIPAddress", "AddPortMapping", "DeletePortMapping"], "SCPD")


def outside(peer):
    _, gw, addr = lab.PEERS[peer]
    require(not lab.search(addr)[0], "unexpected discovery on " + peer)
    for host in {lab.LAN, gw}:
        require(lab.request(host, "/root.xml")[0] == 0, "unexpected description")
        require(lab.request(host, "/control", "<x/>")[0] == 0, "unexpected control")


def isolated_peer(action, *args):
    # The comparison with a distribution daemon remains KVM-only. These
    # helpers run solely inside the transient unit's disposable endpoints.
    peer = run("ip", "netns", "identify").stdout.strip()
    require(os.geteuid() == 0 and peer in lab.PEERS and
            os.path.samefile("/proc/self/ns/net", "/run/netns/" + peer) and
            not os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net") and
            os.stat("/run").st_dev != os.stat("/proc/1/root/run").st_dev and
            ROOT.is_dir() and {name for _, name in socket.if_nameindex()} == {"lo", "eth0"},
            "requires a disposable peer")
    if action == "static":
        require(peer == B, "wrong static server")
        return lab.static_server()
    if action == "traffic":
        require(peer == WAN, "wrong external client")
        return traffic(*args)
    require(args and args[0] == peer, "wrong source")
    if action == "outside":
        require(peer in (WAN, "igd-unknown"), "wrong negative control")
        return outside(peer)
    require(peer in CLIENTS, "wrong LAN client")
    return {"serve": serve, "mapping": mapping, "description": description}[action](*args)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", type=Path, default=Path("/opt/debian-router-b5-2840/current/router-agent"))
    parser.add_argument("--external", action="store_true")
    parser.add_argument("--expiry", action="store_true")
    parser.add_argument("--interrupt", action="store_true")
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--peer", nargs="+", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.peer:
        return isolated_peer(*args.peer)
    private()
    if args.observe:
        return observe()
    with lab.links(dhcp=True), clients():
        agent = str(args.agent.resolve(strict=True))
        exercise(agent, args.external, args.expiry)
        from igd_lifetime_lab import lifecycle, stalled
        lifecycle(agent)
        if args.interrupt:
            interruptions(agent)
            stalled(agent)
    require(not run("ip", "netns").stdout.strip(), "namespace cleanup")
    print("PASS disposable topology removed")


if __name__ == "__main__":
    main()
