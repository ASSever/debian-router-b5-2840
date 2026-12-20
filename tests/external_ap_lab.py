"""External AP simulation in the disposable, rollback-protected Debian lab only."""

import json
from pathlib import Path
import socket
import subprocess as sp
import time
import urllib.error

private = Path("/var/lib/stage67-private")

def run(*args):
    return sp.check_output(args, text=True).strip()

def wait(predicate, seconds=55):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if result := predicate():
                return result
        except (urllib.error.URLError, AssertionError, sp.CalledProcessError):
            pass
        time.sleep(1)
    raise RuntimeError("expected observation timed out")

def net(ns, *args):
    return ("ip", "netns", "exec", ns, *args)

def lan_post(path, body):
    cookie = private / "ap116-lan-cookie"
    target = "https://router.home.arpa:8443"
    args = net("stage67-lan", "curl", "--fail-with-body", "--silent",
            "--show-error", "--noproxy", "*", "--max-time", "6", "--cacert", str(private / "lan.crt"),
            "--resolve", "router.home.arpa:8443:192.0.2.1", "--cookie", str(cookie), "--cookie-jar", str(cookie),
            "-H", f"Origin: {target}", "-H", "Content-Type: application/json", "--data-binary", "@-", target + path)
    return sp.run(args, input=json.dumps(body), check=True, text=True, capture_output=True).stdout

def confirm_lan(tx):
    # The physical NIC and the managed bridge have different gateway MACs.
    run("ip", "-n", "stage67-lan", "neigh", "flush", "to", "192.0.2.1", "dev", "peer")

    def login():
        return bool(lan_post("/api/auth/login", {"password": (private / "fixture-admin").read_text()}))
    wait(login, seconds=105)
    response = json.loads(lan_post("/api/network/lan/confirm", {"transaction_id": tx}))
    assert response["status"] == "confirmed"

def make_ns(ns):
    run("ip", "netns", "add", ns)
    run("ip", "-n", ns, "link", "set", "lo", "up")

def tagged_peer(parent_ns, parent, ns, name, vid):
    make_ns(ns)
    run("ip", "-n", parent_ns, "link", "add", "link", parent, "name", name, "type", "vlan", "id", str(vid))
    run("ip", "-n", parent_ns, "link", "set", name, "netns", ns)
    run("ip", "-n", ns, "link", "set", name, "up")

def get_lease(ns, port, pool, router):
    script = private / "ap116-hook"
    run(*net(ns, "env", "EXPECT_GW=" + router, "udhcpc",
        "-n", "-q", "-i", port, "-t", "8", "-T", "2", "-s", str(script)))
    addresses = json.loads(run("ip", "-n", ns, "-4", "-j", "addr", "show", "dev", port))[0]["addr_info"]
    ip, = [a["local"] for a in addresses]
    assert ip in pool, (ns, ip, pool)
    assert f"default via {router} dev {port}" in run("ip", "-n", ns, "route")
    return ip

def rogue(ns, port):
    probe = sp.run(net(ns, "udhcpc", "-n", "-q", "-i", port, "-t", "2", "-T", "1", "-s", "/bin/true"), capture_output=True)
    assert probe.returncode == 1 and b"no lease" in probe.stdout + probe.stderr, ns

def forwards_to_wan(ns):
    for kind in ("tcp", "udp"):
        run(*net(ns, "python3", "-c", """
import socket, sys
kind = socket.SOCK_STREAM if sys.argv[1] == "tcp" else socket.SOCK_DGRAM
with socket.socket(socket.AF_INET, kind) as s:
    s.settimeout(4)
    s.connect(("100.76.10.1", 18064))
    if kind == socket.SOCK_DGRAM:
        s.sendall(b"stage67")
    assert s.recv(64) == b"100.76.10.100"
""", kind))

def ping(ns, address, allow):
    result = sp.run(net(ns, "ping", "-n", "-c", "1", "-W", "2", address), capture_output=True)
    assert (result.returncode == 0) == allow, (ns, address, allow)

def dns(ns, server, question):
    return run(*net(ns, "dig", "@" + server, question, "A", "+short", "+tries=1", "+time=2"))


def ap_client(vid):
    # A VLAN subinterface and an Ethernet bridge stand in for one SSID.
    ns, tag, bridge, port = (prefix + str(vid) for prefix in ("ap116-g", "tag", "ap", "ssid"))
    make_ns(ns)
    link = ("ip", "-n", "stage67-lan", "link")
    run(*link, "add", "link", "peer", "name", tag, "type", "vlan", "id", str(vid))
    run(*link, "add", bridge, "type", "bridge")
    run(*link, "add", port, "type", "veth", "peer", "name", "client", "netns", ns)
    for dev in (port, tag):
        run(*link, "set", dev, "master", bridge, "up")
    run(*link, "set", bridge, "up")
    # dnsmasq retains VLAN leases when the lab tears down the bridge.
    # Recreating veth pairs must not consume another address on a second run.
    run("ip", "-n", ns, "link", "set", "client", "address", f"02:00:00:01:16:{vid}", "up")


def check(request):
    if socket.gethostname() != "b5-step96" or run("systemd-detect-virt") != "kvm":
        raise RuntimeError("Requires the disposable AP lab")
    original = request("/api/network/routing")["config"]
    assert original["ipv6"] and not original["routes"]

    def status():
        return request("/api/network/lan")

    def change(draft):
        preview = wait(lambda: request("/api/network/lan/preview", 200, "POST", draft), seconds=14)
        candidate = request("/api/network/lan", 202, "POST", dict(preview["candidate"], revision=preview["revision"]))
        return candidate["transaction_id"]

    routing = request("/api/network/routing", 202, "PUT", {"routes": [], "ipv6": None})
    request("/api/network/firewall/confirm", 200, "POST", {"transaction_id": routing["transaction_id"]})
    links = json.loads(run("ip", "-j", "link", "show"))
    by_mac = {link.get("address"): link["ifname"] for link in links}
    extra = by_mac["52:54:00:64:00:15"]
    peer = by_mac["52:54:00:64:00:16"]
    direct = wait(status)["config"]

    # The second virtual Ethernet pair is an access link; the original peer
    # retains its untagged address as the native VLAN and gets tagged VLAN clients.
    make_ns("ap116-access")
    run("ip", "link", "set", "dev", peer, "netns", "ap116-access")
    run("ip", "-n", "ap116-access", "link", "set", "dev", peer, "up")

    native, = status()["external_ap_ports"]
    assert native["name"] == "enp2s0" and native["ready"] and not native["tagged"]
    ap_client(10)
    ap_client(20)
    tagged_peer("stage67-lan", "peer", "ap116-rogue30", "rogue30", 30)
    tagged_peer("ap116-access", peer, "ap116-rogue10", "rogue10", 10)
    bridge = dict(direct, pool_end="192.0.2.102", bridge={"members": ["enp2s0", extra], "stp": False})
    bridge_tx = change(bridge)
    wait(lambda: (result := status())["interface"] == "br-router-lan" and result["ready"])
    confirm_lan(bridge_tx)
    bridge = status()["config"]
    hook = private / "ap116-hook"
    hook.write_text("""#!/bin/sh
    set -eu
    if [ "$1" = bound ] || [ "$1" = renew ]; then
     test "$serverid" = "$EXPECT_GW"
     test "$router" = "$EXPECT_GW"
     test "$dns" = "$EXPECT_GW"
     ip addr replace "$ip/24" dev "$interface"
     ip route replace default via "$router" dev "$interface"
    fi
""")
    hook.chmod(0o700)
    # On the second link, witness a lease through an untagged AP before filtering.
    make_ns("ap116-main")
    link = ("ip", "-n", "ap116-access", "link")
    run(*link, "add", "ordinary", "type", "bridge")
    run(*link, "add", "wifi", "type", "veth", "peer", "name", "client", "netns", "ap116-main")
    for dev in ("wifi", peer):
        run(*link, "set", dev, "master", "ordinary", "up")
    run(*link, "set", "ordinary", "up")
    run("ip", "-n", "ap116-main", "link", "set", "client", "address", "02:00:00:01:16:01", "up")
    get_lease("ap116-main", "client", {"192.0.2.101", "192.0.2.102"}, "192.0.2.1")
    assert dns("ap116-main", "192.0.2.1", "router.home.arpa") == "192.0.2.1"
    forwards_to_wan("ap116-main")
    run(*link, "set", peer, "nomaster")
    run(*link, "del", "ordinary")
    run("ip", "netns", "del", "ap116-main")
    print("PASS 116 ordinary AP bridge, router DHCP server ID, router DNS and WAN")
    segments = [
        {"vid": 10, "role": "guest", "address": "198.18.10.1/24", "pool_start": "198.18.10.100", "pool_end": "198.18.10.100"},
        {"vid": 20, "role": "iot", "address": "198.18.20.1/24", "pool_start": "198.18.20.100", "pool_end": "198.18.20.101"},
    ]
    ports = [{"name":"enp2s0","pvid":1,"tagged":[10,20]}, {"name":extra,"pvid":20,"tagged":[]}]
    plan = dict(segments=segments, ports=ports)
    draft = dict(bridge, bridge=dict(bridge["bridge"], vlan=plan))
    for bad in (
        dict(plan, segments=[segments[0], dict(segments[1], vid=10)]),
        dict(plan, segments=[segments[0], dict(segments[1], address="198.18.10.2/24", pool_start="198.18.10.101", pool_end="198.18.10.102")]),
        dict(plan, ports=[ports[0], dict(ports[1], name="wlp3s0")]),
        dict(plan, ports=[dict(ports[0], tagged=[10, 20, 200]), ports[1]]),
    ):
        bad_draft = dict(draft, bridge=dict(draft["bridge"], vlan=bad))
        request("/api/network/lan/preview", 400, "POST", bad_draft)
    request("/api/network/lan/preview", 409, "POST",
        dict(draft, bridge=dict(draft["bridge"], vlan=dict(plan, segments=[segments[0],
            dict(segments[1], address="100.76.10.10/24", pool_start="100.76.10.11", pool_end="100.76.10.15")]))))
    print("PASS VLAN conflicts, WAN overlap, and management membership rejected", flush=True)

    tx = change(draft)
    wait(lambda: (result := status()).get("vlan_ready") and result["ready"])

    assert not any(p["ready"] for p in status()["external_ap_ports"])
    confirm_lan(tx)

    def ready():
        ports = {p["name"]: p for p in status()["external_ap_ports"]}
        assert set(ports) == {"enp2s0", extra}
        trunk, access = ports["enp2s0"], ports[extra]
        assert trunk["pvid"] == 1 and trunk["tagged"] == [10, 20]
        assert access["pvid"] == 20 and not access["tagged"]
        return all(p["ready"] and p["forwarding"] for p in ports.values())

    wait(ready)
    print("PASS 116 pending gate, trunk and access read-back")
    actual_segments = request("/api/network/lan/segments")["segments"]
    assert {x.get("vlan_id") for x in actual_segments} == {None, 10, 20}
    zone_status = request("/api/network/firewall")["zones"]
    for vid, role in ((10, "guest"), (20, "iot")):
        zone, = [z for z in zone_status if z["name"] == f"vlan-{vid}"]
        assert zone["role"] == role and zone["interfaces"] == [f"router-lan.{vid}"]
    assert not {"router-lan.10", "router-lan.20"}.intersection(next(
        entry["interfaces"] for entry in zone_status if entry["name"] == "unknown"))
    print("PASS firewall read-back classified guest and IoT VLANs as separate zones", flush=True)
    get_lease("ap116-g10", "client", {"198.18.10.100"}, "198.18.10.1")
    pool = {"198.18.20.100", "198.18.20.101"}
    iot = get_lease("ap116-g20", "client", pool, "198.18.20.1")
    access = get_lease("ap116-access", peer, pool - {iot}, "198.18.20.1")
    rogue("ap116-rogue10", "rogue10")
    rogue("ap116-rogue30", "rogue30")
    ping("ap116-g20", access, True)
    ping("ap116-g10", iot, False)
    ping("ap116-access", "198.18.10.100", False)
    ping("ap116-g10", "192.0.2.100", False)
    ping("stage67-lan", "198.18.10.100", False)
    for ns in ("ap116-g10", "ap116-g20", "ap116-access"):
        forwards_to_wan(ns)
    assert dns("ap116-g10", "198.18.10.1", "node.lab.test") == "100.76.10.1"
    assert dns("ap116-g20", "198.18.20.1", "node.lab.test") == "100.76.10.1"
    assert dns("ap116-g10", "198.18.10.1", "router.home.arpa") == ""
    assert dns("stage67-lan", "192.0.2.1", "router.home.arpa") == "192.0.2.1"

    print("PASS 116 SSID bridges, native, scoped DHCP/DNS, rogue tags, isolation, TCP/UDP NAT")
    run("bridge", "vlan", "del", "dev", "enp2s0", "vid", "10")
    wait(lambda: not any(p["ready"] for p in status()["external_ap_ports"]), seconds=10)
    run("bridge", "vlan", "add", "dev", "enp2s0", "vid", "10")
    wait(ready)
    print("PASS 116 missing tag blocks readiness and recovery verified")
    tx = change(bridge)
    wait(lambda: (result := status())["ready"] and not result.get("vlan_ready"))
    confirm_lan(tx)
    tx = change(direct)
    wait(lambda: status()["interface"] == "enp2s0" and status()["ready"])
    confirm_lan(tx)
    for vid in ("10", "20"):
        run("ip", "-n", "stage67-lan", "link", "del", "tag" + vid)
        run("ip", "-n", "stage67-lan", "link", "del", "ap" + vid)
        run("ip", "netns", "del", "ap116-g" + vid)
    for vid in ("10", "30"):
        run("ip", "netns", "del", "ap116-rogue" + vid)
    run("ip", "-n", "ap116-access", "link", "set", peer, "netns", "1")
    run("ip", "netns", "del", "ap116-access")
    for port in (peer, extra):
        run("ip", "link", "set", port, "down")
    routing = request("/api/network/routing", 202, "PUT", original)
    wait(lambda: request("/api/network/routing")["ipv6_active"])
    request("/api/network/firewall/confirm", 200, "POST", {"transaction_id": routing["transaction_id"]})
    run("ip", "-n", "stage67-lan", "-6", "route", "replace", "2001:db8:64:2::/64", "via",
        "2001:db8:64:1::1", "dev", "peer", "src", "2001:db8:64:1::100")
    run("resolvectl", "dns", "enp2s0", "192.0.2.100")
    run("resolvectl", "domain", "enp2s0", "~policy.test")
    run("resolvectl", "default-route", "enp2s0", "no")
    assert status()["config"] == direct
    print("PASS 116 restored native LAN and dual stack")
