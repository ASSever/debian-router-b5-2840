#!/usr/bin/env python3
"""Debian 13 disposable VM only. All traffic stays on fresh veth pairs."""
import argparse
import contextlib
import http.client
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROUTER = "b5-igd"
LAN = "192.0.2.1"
WAN = "198.51.100.1"
OTHER = "203.0.113.1"
PEERS = {
    "igd-a": ("port1", LAN, "192.0.2.10"),
    "igd-b": ("port2", LAN, "192.0.2.11"),
    "igd-wan": ("wan0", WAN, "198.51.100.2"),
    "igd-unknown": ("other0", OTHER, "203.0.113.2"),
}
GROUP = "239.255.255.250"
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"
DEVICE = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
HERE = str(Path(__file__).resolve())
PY = [sys.executable, "-IB", HERE]
PORT = 49152


def require(result, reason):
    if not result:
        raise RuntimeError(reason)


def command(*args, ns=None):
    return (["ip", "netns", "exec", ns] if ns else []) + list(args)


def run(*args, ns=None, data=None, success=True):
    p = sp.run(command(*args, ns=ns), input=data, text=True, capture_output=True, timeout=16)
    if success:
        require(p.returncode == 0, f"{args[0]} failed in {ns}: {p.stderr[-600:]}")
    return p


def start(*args, ns):
    return sp.Popen(command(*args, ns=ns), stdout=sp.DEVNULL, stderr=sp.PIPE, text=True)


@contextlib.contextmanager
def process(*args, ns=ROUTER):
    p = start(*args, ns=ns)
    try:
        time.sleep(0.35)
        require(p.poll() is None, "listener failed")
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
        if p.returncode not in (0, -9, -15):
            raise RuntimeError(f"test process failed {p.returncode}: {p.stderr.read()[-600:]}")
        p.stderr.close()


def rules(ns):
    return run("nft", "-s", "list", "ruleset", ns=ns).stdout


@contextlib.contextmanager
def links(*, dhcp=False):
    names = [ROUTER, *PEERS]
    existing = {line.split()[0] for line in run("ip", "netns").stdout.splitlines()}
    require(existing.isdisjoint(names), "test name occupied")
    owned = []
    try:
        for name in names:
            run("ip", "netns", "add", name)
            owned.append(name)
            run("ip", "link", "set", "lo", "up", ns=name)
        def ip(*args):
            run("ip", *args, ns=ROUTER)
        ip("link", "add", "lan0", "type", "bridge", "mcast_snooping", "0")
        ip("addr", "add", LAN + "/24", "dev", "lan0")
        ip("link", "set", "lan0", "up")
        for idx, (peer, (port, gw, address)) in enumerate(PEERS.items(), 1):
            ip("link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", peer)
            if gw == LAN:
                ip("link", "set", port, "master", "lan0")
            else:
                ip("addr", "add", gw + "/24", "dev", port)
            ip("link", "set", port, "up")
            if dhcp and gw == LAN:
                run("ip", "link", "set", "eth0", "address", f"02:00:00:00:00:{idx+9}", ns=peer)
            run("ip", "link", "set", "eth0", "up", ns=peer)
            if not dhcp or gw != LAN:
                run("ip", "addr", "add", address + "/24", "dev", "eth0", ns=peer)
                run("ip", "route", "add", "default", "via", gw, ns=peer)
            if gw == LAN:
                run("ip", "-6", "addr", "add", f"2001:db8:1::{idx+1}/64",
                    "dev", "eth0", "nodad", ns=peer)
        ip("-6", "addr", "add", "2001:db8:1::1/64", "dev", "lan0", "nodad")
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=ROUTER)
        run("nft", "-f", "-", ns=ROUTER, data="""
table ip fixture {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "wan0" ip daddr 198.51.100.1 tcp dport 41000 dnat to 192.0.2.11:41001
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  ct state established,related accept
  iifname "wan0" oifname "lan0" ip daddr 192.0.2.11 tcp dport 41001 ct status dnat accept
 }
}
""")
        yield
    finally:
        for name in reversed(owned):
            run("ip", "netns", "del", name)


def static_server():
    with socket.create_server(("192.0.2.11", 41001)) as listener:
        while True:
            c, _ = listener.accept()
            with c:
                c.sendall(b"static-ok")


def static_ok(expected=True):
    result = run(*PY, "--client", "static", ns="igd-wan")
    require(result.stdout.strip() == str(expected), "unexpected static result")


def request(host, path, body=None, action="GetExternalIPAddress"):
    conn = http.client.HTTPConnection(host, PORT, timeout=0.5)
    try:
        headers = {"Host": f"{LAN}:{PORT}"}
        if body is not None:
            headers.update({"SOAPAction": f'"{SERVICE}#{action}"', "Content-Type": "text/xml"})
        conn.request("GET" if body is None else "POST", path, body, headers)
        res = conn.getresponse()
        return res.status, res.read(8192)
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        conn.close()


def search(src, host=GROUP):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.38)
        s.bind((src, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.sendto((f"M-SEARCH * HTTP/1.1\r\nHOST: {GROUP}:1900\r\n"
                  f'MAN: "ssdp:discover"\r\nMX: 1\r\nST: {DEVICE}\r\n\r\n').encode(), (host, 1900))
        try:
            return s.recvfrom(4096)
        except TimeoutError:
            return b"", None


def client(mode):
    if mode == "static":
        try:
            with socket.create_connection((WAN, 41000), 0.6) as s:
                print(s.recv(32) == b"static-ok")
        except OSError:
            print(False)
        return
    if mode == "server":
        return static_server()
    peer, state = mode.split(",")
    _, gw, src = PEERS[peer]
    active = state == "on" and peer == "igd-a"
    reply, sender = search(src)
    if not active:
        require(not reply, "unexpected SSDP on " + peer)
        for host in {LAN, gw}:
            require(request(host, "/root.xml")[0] == 0, "unexpected HTTP on " + peer)
            require(request(host, "/control", "<x/>")[0] == 0, "unexpected SOAP on " + peer)
        return
    require(sender == (LAN, 1900) and b"HTTP/1.1 200 OK" in reply and
            f"LOCATION: http://{LAN}:{PORT}/root.xml\r\n".encode() in reply, "discovery")
    require(not search(src, LAN)[0], "unexpected unicast discovery")
    require(request("2001:db8:1::1", "/root.xml")[0] == 0, "IPv6 HTTP")
    status, root = request(LAN, "/root.xml")
    require(status == 200 and ET.fromstring(root).findtext(".//{*}controlURL") == "/control", "root")
    status, scpd = request(LAN, "/wan.xml")
    require(status == 200 and [x.text for x in ET.fromstring(scpd).findall(".//{*}action/{*}name")] ==
            ["GetExternalIPAddress"], "action list")
    for action in ("GetExternalIPAddress", "AddPortMapping", "DeletePortMapping", "AddPinhole"):
        args = "<NewInternalClient>192.0.2.11</NewInternalClient>" if action == "AddPortMapping" else ""
        body = ('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                f'<u:{action} xmlns:u="{SERVICE}">{args}</u:{action}></s:Body></s:Envelope>')
        status, response = request(LAN, "/control", body, action)
        xml = ET.fromstring(response)
        if action == "GetExternalIPAddress":
            require(status == 200 and xml.findtext(".//NewExternalIPAddress") == WAN, "capability")
        else:
            require(status == 500 and xml.findtext(".//{*}errorCode") == "401", "unsupported " + action)
    require(request(LAN, "/control", "<x/>")[0] == 500, "malformed SOAP")


def check_clients(state):
    for peer in PEERS:
        run(*PY, "--client", peer + "," + state, ns=peer)
    static_ok()
    print("PASS", state, "authorized and second LAN, WAN, unknown, independent static flow", flush=True)


def comparison(root):
    # Extract the packages in a disposable guest. Never start the packaged
    # service or run its init script outside this throwaway namespace.
    daemon = root / "usr/sbin/miniupnpd"
    lib = root / "usr/lib/x86_64-linux-gnu"
    control = root / "usr/bin/upnpc"
    init = root / "etc/miniupnpd/nft_init.sh"
    before = rules(ROUTER)
    require("table inet filter" not in before, "foreign owner")
    version = run(str(daemon), "--version", ns=ROUTER)
    print((version.stdout + version.stderr).strip(), flush=True)
    require("netfilter(nftables)" in version.stdout + version.stderr, "unexpected backend")
    with tempfile.TemporaryDirectory() as work:
        cfg = Path(work) / "mini.conf"
        cfg.write_text("""ext_ifname=wan0
ext_ip=198.51.100.1
listening_ip=lan0
port=49154
enable_upnp=yes
enable_pcp_pmp=no
secure_mode=yes
ext_allow_private_ipv4=yes
allow 40000-40009 192.0.2.10/32 40000-40009
deny 0-65535 0.0.0.0/0 0-65535
""", encoding="ascii")
        run("sh", str(init), ns=ROUTER)
        try:
            require("policy drop" in run("nft", "list", "table", "inet", "filter", ns=ROUTER).stdout,
                    "init behavior changed")
            static_ok(False)
            with process(str(daemon), "-d", "-4", "-P", work + "/pid", "-f", str(cfg)):
                listeners = run("ss", "-Hlnut", ns=ROUTER).stdout
                require(":1900 " in listeners and ":49154 " in listeners, "miniupnpd listeners")
                for peer in ("igd-a", "igd-b"):
                    result = run("env", "LD_LIBRARY_PATH=" + str(lib), str(control),
                                 "-m", PEERS[peer][2], "-s", ns=peer, success=False)
                    require("ExternalIPAddress = " + WAN in result.stdout, "miniupnpd read action " +
                            peer + ": " + result.stdout[-360:])
                print("PASS miniupnpd control both LAN sources, init blocked independent static flow", flush=True)
        finally:
            run("nft", "delete", "table", "inet", "filter", ns=ROUTER)
        require(before == rules(ROUTER), "miniupnpd side effects")
        static_ok()


def check_off():
    ss = run("ss", "-Hlnut", ns=ROUTER).stdout
    require(all(f":{p} " not in ss for p in (1900, PORT, 5351)), "orphan listener")


def independent_read(candidate):
    lib = candidate / "usr/lib/x86_64-linux-gnu/libminiupnpc.so.18"
    result = run(sys.executable, "-IBc", """
import ctypes as c, sys
get = c.CDLL(sys.argv[1]).UPNP_GetExternalIPAddress
get.argtypes = [c.c_char_p, c.c_char_p, c.c_char_p]
out = c.create_string_buffer(64)
if get(sys.argv[2].encode(), sys.argv[3].encode(), out) != 0:
    raise RuntimeError("GetExternalIPAddress failed")
print(out.value.decode("ascii"))
""", str(lib), f"http://{LAN}:{PORT}/control", SERVICE, ns="igd-a")
    require(result.stdout.strip() == WAN, "independent UPnP control point")
    print("PASS libminiupnpc GetExternalIPAddress", flush=True)


def exercise(agent, candidate, expiry):
    before = rules(ROUTER)
    command_args = [str(agent), "igd-probe"]
    require(run(*command_args, success=False).returncode != 0, "accepted guest root namespace")
    require(run(*command_args, ns="igd-b", success=False).returncode != 0, "wrong namespace")
    check_off()
    check_clients("off")
    if candidate:
        comparison(candidate)
    # Force a partial startup failure after the HTTP bind. Neither socket
    # should outlive the failing process.
    with process(sys.executable, "-IBc", "import socket,time; s=socket.socket(2,2); "
                 "s.bind(('0.0.0.0',1900)); time.sleep(8)"):
        result = run(*command_args, ns=ROUTER, success=False)
        require(result.returncode != 0 and "address already in use" in result.stderr, "bind failure")
    check_off()
    with process(*command_args) as probe:
        status = Path(f"/proc/{probe.pid}/status").read_text()
        require("Uid:\t65534\t65534\t65534\t65534" in status and
                "CapEff:\t0000000000000000" in status, "unexpected authority")
        ss = run("ss", "-Hlnut", ns=ROUTER).stdout
        require(":5351 " not in ss and ":1900 " in ss and f":{PORT} " in ss, "listener scope")
        check_clients("on")
        if candidate:
            independent_read(candidate)
        require(rules(ROUTER) == before, "read operation changed rules")
        probe.terminate()
        require(probe.wait(timeout=3) == 0, "graceful exit")
    check_off()
    with process(*command_args) as probe:
        probe.kill()
        probe.wait(timeout=3)
    check_off()
    if expiry:
        then = time.monotonic()
        with process(*command_args) as probe:
            require(probe.wait(timeout=96) == 0, "lifetime exit")
        elapsed = time.monotonic() - then
        require(89.5 <= elapsed <= 96, "lifetime")
        print(f"PASS expiry {elapsed:.2f}s", flush=True)
        check_off()
    check_clients("off")
    require(rules(ROUTER) == before, "probe left changes")
    print("PASS wrong namespace, bind conflict, TERM, KILL, unchanged nft", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", type=Path, default=Path("/opt/debian-router-b5-2840/current/router-agent"))
    parser.add_argument("--candidate", type=Path, help="directory with extracted Debian packages")
    parser.add_argument("--expiry", action="store_true")
    parser.add_argument("--client", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(os.geteuid() == 0 and run("systemd-detect-virt", "--vm").stdout.strip() in ("kvm", "qemu"),
            "requires a disposable KVM guest")
    if args.client:
        require(run("ip", "netns", "identify").stdout.strip() in PEERS, "wrong client namespace")
        return client(args.client)
    host = rules(None)
    with links(), process(*PY, "--client", "server", ns="igd-b"):
        exercise(args.agent.resolve(strict=True), args.candidate, args.expiry)
    require(host == rules(None), "guest root nft changed")
    print("PASS IGD scope, static service, cleanup and original guest rules")


if __name__ == "__main__":
    main()
