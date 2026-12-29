"""Exercise distinct forwarding, WireGuard and Proxy stacks without host links."""
from contextlib import ExitStack
from copy import deepcopy
import json
import os
import re
import resource
import subprocess as sp
import sys
import time

import managed_proxy_lab as proxy
import wireguard_psk_lab as wg
from tun_lab import BOX, run, ns, spawn
from transparent_lab import AGENT

MIDDLE = wg.LAN
BRIDGE = "clients"
VPN, TUN, DIRECT = "b5pairwg", "b5pairproxy", "b5pairplain"
PROXY, REMOTE, OUT = "b5pair-tun", "proxy-wan", "b5pair-direct"
X, Y = wg.TARGETS, ["198.51.100.109", "2001:db8:99::109"]
GATE = ["198.18.0.1", "2001:db8:10::1"]
CLIENTS = {
    key: (f"02:00:00:00:02:0{i}", [f"198.18.0.{i}", f"2001:db8:10::{i}"])
    for i, key in enumerate(("a", "b", "c"), 2)
}
EGRESS = {"wg": wg.INSIDE, "proxy": ["198.18.11.1", "2001:db8:31::1"],
          "plain": ["198.18.12.1", "2001:db8:32::1"]}
LINK = ["198.18.10.100", "2001:db8:30::100"]
NEXT = ["198.18.10.1", "2001:db8:30::1"]
DIRECT_GW = ["198.18.12.2", "2001:db8:32::2"]
UNDERLAY = ["198.18.11.2", "2001:db8:31::2"]


def mid(*args, **kw):
    return ns(MIDDLE, *args, **kw)


def link(left, device, right, other, a, b):
    ns(left, "ip", "link", "add", device, "type", "veth", "peer", "name", other, "netns", right)
    for space, name, pair in ((left, device, a), (right, other, b)):
        ns(space, "ip", "link", "set", name, "up")
        for addr in pair:
            ns(space, "ip", "addr", "add", *proxy.lab.address(addr), "dev", name)


def endpoints(stack, space, targets):
    for addr in targets:
        ns(space, "ip", "addr", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")
        for proto in ("tcp", "udp"):
            spawn(stack, space, sys.executable, "-B", wg.LAB, "echo", addr, proto, "9108")


def witness(space):
    ns(space, "nft", "-f", "-", data="""table inet witness {
 chain input { type filter hook input priority -10; policy accept;
  tcp flags & (syn | ack) == syn tcp dport 9108 counter
  udp dport 9108 counter
 }
}
""")


def visits():
    result = {}
    for key, space in zip(("wg", "proxy", "plain"), (wg.WAN, REMOTE, OUT)):
        text = ns(space, "nft", "list", "table", "inet", "witness")
        result[key] = sum(map(int, re.findall(r"counter packets (\d+)", text)))
    return result


def topology(stack, roles):
    assert roles["lan"] == "enp2s0" and roles["wan"] == "enp1s0"
    run("ip", "netns", "attach", "b5pair-vpn", "1")
    for space in (*CLIENTS, PROXY, REMOTE, OUT):
        run("ip", "netns", "add", space)
        ns(space, "ip", "link", "set", "lo", "up")
    mid("ip", "link", "set", "peer", "down")
    mid("ip", "link", "set", "peer", "name", VPN)
    mid("ip", "link", "set", VPN, "up")
    if wg.CLIENT6 not in mid("ip", "-6", "addr", "show", VPN):
        mid("ip", "-6", "addr", "add", wg.CLIENT6 + "/64", "dev", VPN, "nodad")
    for af in ["-4", "-6"]:
        if mid("ip", af, "route", "show", "default"):
            mid("ip", af, "route", "del", "default")
    mid("ip", "link", "add", BRIDGE, "type", "bridge")
    mid("ip", "link", "set", BRIDGE, "up")
    for addr in GATE:
        mid("ip", "addr", "add", *proxy.lab.address(addr), "dev", BRIDGE)
    for name, (mac, ips) in CLIENTS.items():
        link(MIDDLE, "port"+name, name, "peer", [], ips)
        mid("ip", "link", "set", "port"+name, "master", BRIDGE)
        mid("bridge", "link", "set", "dev", "port"+name, "isolated", "on")
        ns(name, "ip", "link", "set", "peer", "address", mac)
        for addr in GATE:
            ns(name, "ip", "route", "add", "default", "via", addr)
    link(MIDDLE, TUN, PROXY, roles["lan"], LINK, NEXT)
    link(PROXY, roles["wan"], REMOTE, "peer", EGRESS["proxy"], UNDERLAY)
    link(MIDDLE, DIRECT, OUT, "peer", EGRESS["plain"], DIRECT_GW)
    for space in (OUT, REMOTE):
        endpoints(stack, space, X+Y)
    endpoints(stack, wg.WAN, Y)
    for space in (OUT, REMOTE, wg.WAN):
        witness(space)
    ns(wg.WAN, "nft", "-f", "-", data="""table inet outside {
 chain input { type filter hook input priority -20; policy accept;
  iifname "peer" meta l4proto { tcp, udp } th dport 9108 counter
  iifname "peer" udp dport 51828 counter
 }
}
""")
    for i, af in enumerate(("-4", "-6")):
        ns(PROXY, "ip", af, "route", "add", "default", "via", UNDERLAY[i])
        mid("ip", af, "route", "add", "default", "via", DIRECT_GW[i])
        for table, mark, hop in (("24160", "0x20000000", ["192.0.2.1", "2001:db8:64:1::1"][i]),
                                 ("24170", "0x10000000", NEXT[i])):
            mid("ip", af, "route", "add", "default", "via", hop, "table", table)
            mid("ip", af, "route", "add", "unreachable", "default", "metric", "32767", "table", table)
            mid("ip", af, "rule", "add", "pref", table, "iif", BRIDGE, "fwmark", mark, "lookup", table)
    ns(PROXY, "nft", "-f", "-", data="""table inet debian_router_edge {
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "enp2s0" oifname "enp1s0" counter accept
  iifname "enp2s0" counter drop
 }
}
""")
    ns(PROXY, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    proxy.lab.wait_for(lambda: "tentative" not in mid("ip", "-6", "addr"))
    assert mid("sysctl", "-n", "net.ipv4.ip_forward") == "0"


def gateway(stack):
    def invoke(*args, data=None):
        return ns(PROXY, *proxy.CLI, *args, data=json.dumps(data))
    root = proxy.ROOT / "proxy-routing"
    gen = root / "generation-198"
    gen.mkdir(parents=True)
    (root / "active").symlink_to(gen.name)
    cfg = proxy.synthetic(proxy.ROOT, EGRESS["proxy"])
    (gen/"config.json").write_text(json.dumps(cfg))
    spawn(stack, PROXY, BOX, "run", "-c", proxy.ROOT/"server")
    mac, = [item["address"] for item in json.loads(mid("ip", "-j", "link", "show", TUN))]
    request = dict(policy=dict(group="lab", seconds=0, client=LINK[0], proxy=X[0], block=Y[0],
                               dual=dict(mac=mac, client=LINK[1], proxy=X[1], block=Y[1])))
    rev = json.loads(invoke("preview", data=request))["revision"]
    invoke("confirm", rev, data=request)

    def start():
        proc = spawn(stack, PROXY, *proxy.CLI, "run")
        proxy.lab.wait_for(lambda: json.loads(invoke("status"))["ready"])
        return proc

    def stop(proc):
        proxy.lab.stop(proc)
        state = json.loads(invoke("status"))
        assert state["shield"] and not state["ready"]
    return rev, start, stop, lambda: invoke("release", rev, "confirm-isolated")


def vpn(stack):
    configure, cfg, secrets = wg.key_pair(stack)
    psk = run("wg", "genpsk")
    configure(psk)
    secrets.append(psk)

    def call(action, **kw):
        if action != "status":
            kw["revision"] = call("status")["revision"]
        body = json.dumps(dict(action="client-"+action, **kw)).encode()
        proc = sp.run([AGENT, "vpn"], input=body, capture_output=True, timeout=16)
        assert not any(key.encode() in proc.stdout + proc.stderr for key in secrets)
        assert proc.returncode == 0 and not proc.stderr, action
        return json.loads(proc.stdout)
    assert not call("status")["active"]
    imported = call("import", config=cfg+"PresharedKey = "+psk+"\n", selection=wg.SELECTED)
    assert imported["preshared_key_set"]
    assert call("enable")["active"] and call("probe")["probe"] == "ok"
    assert call("status")["kill_switch"] == "tunnel_only"
    return imported["revision"], call


def packet(name, family, dest, proto):
    mac, ips = CLIENTS[name]
    return dict(zone="lan", source=ips[family], mac=mac, destination=dest[family], protocol=proto, port=9108)


def snapshot(vrev, prev, simulated=False):
    def attachment(dev, target, revision, endpoint):
        if simulated:
            index = [VPN, TUN, DIRECT].index(dev) + 2
            return dict(profile=target, revision=revision, endpoint=endpoint, index=index, namespace=index)
        row, = json.loads(mid("ip", "-j", "-d", "link", "show", dev))
        return dict(profile=target, revision=revision, endpoint=endpoint, index=row["ifindex"],
                    namespace=row["link_netnsid"])
    pair = dict(generation=1, ingress=BRIDGE, vpn=attachment(VPN, "wg", vrev, "100.76.10.1"),
                proxy=attachment(TUN, "proxy", prev, "127.0.0.1"), plain=attachment(DIRECT, "plain", "", ""))
    profiles = [dict(id="wg", kind="wireguard", engine="wireguard", ipv6=True, ready=True),
                dict(id="proxy", kind="proxy", engine="tun", ipv6=True, ready=True),
                dict(id="plain", kind="direct", ipv6=True, ready=True)]
    rules = []
    for name, dest, target in [("a", X, "wg"), ("b", X, "proxy"), ("b", Y, "wg"), ("c", X, "plain")]:
        for i in [0, 1]:
            pkt = packet(name, i, dest, "any")
            pkt.pop("port")
            rules.append(dict(pkt, id=name+("x" if dest == X else "y")+str(i), priority=len(rules)+1,
                              profile=target))
    return dict(pair=pair, profiles=profiles, packet=packet("a", 0, X, "tcp"), local=GATE, routes=[],
                guards=[dict(mac=CLIENTS["a"][0], addresses=CLIENTS["a"][1], profile="wg")],
                occupied=[], forwarding=True, rules=rules)


def render(case, reject=False):
    p = sp.run(["ip", "netns", "exec", MIDDLE, AGENT, "path-pair-batch"],
               input=json.dumps(case), text=True, capture_output=True, timeout=10)
    if reject:
        assert p.returncode and not p.stdout
        return
    assert not p.returncode, p.stderr
    return p.stdout


def apply(case):
    before = mid("nft", "-s", "list", "ruleset")
    batch = render(case)
    assert before == mid("nft", "-s", "list", "ruleset")
    mid("nft", "-c", "-f", "-", data=batch)
    broken = sp.run(["ip", "netns", "exec", MIDDLE, "nft", "-f", "-"], text=True,
                    input=batch+"delete chain inet b5_pair nonexistent\n", capture_output=True)
    assert broken.returncode and before == mid("nft", "-s", "list", "ruleset")
    mid("nft", "-f", "-", data=batch)
    replay = sp.run(["ip", "netns", "exec", MIDDLE, "nft", "-f", "-"], text=True,
                    input=batch, capture_output=True)
    assert replay.returncode


def compare(case, changes=None):
    counts = dict(wg=0, proxy=0, plain=0, blocked=0)
    for name, dest, target in [("a", X, "wg"), ("b", X, "proxy"), ("b", Y, "wg"), ("c", X, "plain")]:
        label = name+("x" if dest == X else "y")
        want = (changes or {}).get(label, target)
        for i in [0, 1]:
            for proto in ["tcp", "udp"]:
                pkt = packet(name, i, dest, proto)
                d = json.loads(run(AGENT, "path-simulate", data=json.dumps(dict(case, packet=pkt))))
                assert d["rule"] == label+str(i)
                if want != "blocked":
                    assert d["target"] == want and d["reason"] == "selected", d["reason"]
                hits = counters().get(d["rule"], 0)
                before = visits()
                got = ns(name, sys.executable, "-B", __file__, "probe", dest[i], proto, pkt["source"])
                expected = "blocked" if want == "blocked" else EGRESS[want][i]
                assert got == expected, (label, i, proto, want, got, d["reason"])
                after = visits()
                assert all(after[k]-before[k] == int(k==want) for k in before), (label, want, before, after)
                if want != "blocked":
                    assert counters()[d["rule"]] > hits
                counts[want] += 1
    print("PASS at", int(time.time()), "generation", case["pair"]["generation"], counts, "observed", visits(), flush=True)


def counters():
    lines = mid("nft", "list", "chain", "inet", "b5_pair", "gate")
    totals = {}
    for value, rule in re.findall(r'counter packets (\d+).*?comment "([a-z0-9]+)"', lines):
        totals[rule] = totals.get(rule, 0) + int(value)
    return totals


def outside():
    data = ns(wg.WAN, "nft", "list", "table", "inet", "outside")
    return list(map(int, re.findall(r"counter packets (\d+)", data)))


def rejected(case):
    before = mid("nft", "-s", "list", "ruleset")
    render(dict(case, occupied=[dict(owner="pbr", table=24180)]), reject=True)
    render({k:v for k,v in case.items() if k != "pair"}, reject=True)
    render(dict(case, pair=dict(case["pair"], proxy=case["pair"]["vpn"])), reject=True)
    render(dict(case, pair=dict(case["pair"], ingress="wrong")), reject=True)
    altered = deepcopy(case)
    altered["pair"]["generation"] += 1
    altered["pair"]["proxy"]["namespace"] += 2000
    render(altered, reject=True)
    mid("ip", "-6", "rule", "add", "pref", "30", "lookup", "main")
    render(dict(case, pair=dict(case["pair"], generation=2)), reject=True)
    mid("ip", "-6", "rule", "del", "pref", "30")
    mid("ip", "link", "add", "name", "extra", "type", "dummy")
    mid("ip", "link", "set", "extra", "up")
    invalid = deepcopy(case)
    invalid["pair"]["generation"] += 1
    render(invalid, reject=True)
    mid("ip", "link", "del", "extra")
    mid("bridge", "link", "set", "dev", "porta", "isolated", "off")
    render(invalid, reject=True)
    mid("bridge", "link", "set", "dev", "porta", "isolated", "on")
    invalid["pair"]["proxy"]["endpoint"] = "203.0.113.1"
    render(invalid, reject=True)
    # A revision change cannot take ownership of an installed table.
    altered = deepcopy(case)
    altered["pair"]["vpn"]["revision"] = "0"*32
    altered["pair"]["generation"] += 1
    render(altered, reject=True)
    altered = deepcopy(case)
    altered["pair"]["generation"] += 1
    altered["guards"][0]["addresses"].reverse()
    proposal = render(altered)
    denied = sp.run(["ip", "netns", "exec", MIDDLE, "nft", "-f", "-"], text=True,
                    input=proposal, capture_output=True)
    assert denied.returncode and before == mid("nft", "-s", "list", "ruleset")
    print("PASS denied composition, stale owner, foreign rules and wrong namespace without writes")


def pinned():
    with proxy.socket_for(X[0], "udp") as sock:
        sock.bind((CLIENTS["b"][1][0], 0))
        sock.connect((X[0], 9108))
        sock.send(b"first")
        assert sock.recv(128).decode() == EGRESS["proxy"][0]
        print("ready", flush=True)
        assert sys.stdin.readline().strip() == "continue"
        sock.settimeout(.75)
        sock.send(b"second")
        try:
            sock.recv(128)
        except TimeoutError:
            print("blocked")
            return
        raise AssertionError("old connection crossed paths")


def change(case, selected, *, strict="wg", wg_up=True, proxy_up=True):
    case["pair"]["generation"] += 1
    for r in case["rules"]:
        if r["id"].startswith("bx"):
            r["profile"] = selected
        if r["id"].startswith("ax"):
            r["profile"] = strict
    case["profiles"][0]["ready"] = wg_up
    case["profiles"][1]["ready"] = proxy_up
    apply(case)


def exercise(stack):
    roles = wg.sandbox()
    wg.topology(roles)
    topology(stack, roles)
    vrev, client = vpn(stack)
    prev, start, stop, release = gateway(stack)
    proc = start()
    case = snapshot(vrev, prev)
    assert "dev enp1s0" in run("ip", "route", "get", "100.76.10.1")
    assert client("status")["revision"].split("-guard-")[0] == vrev
    assert json.loads(ns(PROXY, *proxy.CLI, "status"))["revision"] == prev
    print("PASS real endpoint on its WAN and two active protected executors", EGRESS)
    apply(case)
    rejected(case)
    mid("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    compare(case)
    # The independent peer goes offline, the intent and classifier stay unchanged.
    ns(wg.WAN, "nft", "-f", "-", data="""table inet outage {
 chain input { type filter hook input priority -5; policy accept;
  iifname "peer" udp dport 51828 counter drop
 }
}
""")
    assert client("probe")["probe"] == "failed"
    compare(case, dict(ax="blocked", by="blocked"))
    ns(wg.WAN, "nft", "delete", "table", "inet", "outage")
    assert client("probe")["probe"] == "ok"
    compare(case)

    with sp.Popen(["ip", "netns", "exec", "b", sys.executable, "-Bu", __file__, "pinned"],
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as old:
        assert old.stdout.readline().strip() == "ready"
        stop(proc)
        change(case, "wg", proxy_up=False)
        before = visits()
        assert old.communicate("continue\n", timeout=4)[0].strip() == "blocked"
        assert old.returncode == 0 and before == visits()
    compare(case, dict(bx="wg"))
    change(case, "proxy", proxy_up=False)
    compare(case, dict(bx="blocked"))
    proc = start()
    change(case, "proxy")
    compare(case)
    assert client("disable")["kill_switch"] == "blocked"
    compare(case, dict(ax="blocked", by="blocked"))
    change(case, "proxy", strict="plain", wg_up=False)
    assert proxy.lab.forecast(case)["reason"] == "protected_client"
    compare(case, dict(ax="blocked", by="blocked"))
    assert client("enable")["active"] and client("probe")["probe"] == "ok"
    change(case, "proxy")
    compare(case)
    clear, encrypted = outside()
    assert not clear and encrypted > 0
    print("PASS independent counters", visits(), "underlay clear/encrypted", clear, encrypted)

    rollback(client, proc, stop, release, case["pair"]["generation"])


def rollback(client, proc, stop, release, generation):
    # Rollback: stop forwarding first. Remove only the previous verified
    # classifier. Keep both shields while the independent VPN is tested.
    mid("sysctl", "-qw", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0")
    assert mid("sysctl", "-n", "net.ipv4.ip_forward") == mid("sysctl", "-n", "net.ipv6.conf.all.forwarding") == "0"
    owner, = re.findall(r"chain (pair_[0-9a-f]{64}_" + str(generation) + ") ", mid("nft", "list", "table", "inet", "b5_pair"))
    mid("nft", "-f", "-", data=f"delete chain inet b5_pair {owner}\ndelete table inet b5_pair\n")
    assert not mid("nft", "list", "tables")
    for af in ["-4", "-6"]:
        for table in ["24160", "24170"]:
            mid("ip", af, "rule", "del", "pref", table)
            mid("ip", af, "route", "flush", "table", table)
        mid("ip", af, "route", "del", "default")
    for addr in ["192.0.2.1", "2001:db8:64:1::1"]:
        mid("ip", "route", "add", "default", "via", addr)
    stop(proc)
    assert client("status")["kill_switch"] == "tunnel_only" and client("probe")["probe"] == "ok"
    for i, addr in enumerate(X):
        assert mid(sys.executable, "-B", __file__, "probe", addr, "udp", wg.SELECTED[["ipv4","ipv6"][i]]) == wg.INSIDE[i]
    assert not outside()[0]
    release()
    assert client("disable")["kill_switch"] == "blocked"
    assert client("unprotect", confirm_direct=True)["kill_switch"] == "off"
    assert not client("rollback")["active"]
    assert mid(sys.executable, "-B", __file__, "probe", X[0], "udp", wg.CLIENT) == wg.DIRECT
    assert outside()[0] == 1
    print("PASS independent VPN after detaching, explicit isolated cleanup, direct positive control")


def api_test():
    from regression_lab import authenticated, guard
    guard()
    q = authenticated()
    try:
        sample = snapshot("1"*32, "2"*64, simulated=True)
        for label, src, dst in [("wg","a",X), ("proxy","b",X), ("wg","b",Y), ("plain","c",X)]:
            for i in [0,1]:
                sample["packet"] = packet(src, i, dst, "udp")
                d = q("/api/network/path/simulate", 200, "POST", sample)
                assert d == proxy.lab.forecast(sample) and d["target"] == label
        sample.pop("pair")
        assert q("/api/network/path/simulate", 200, "POST", sample)["reason"] == "incompatible_engines"
        print("PASS API/agent eight predictions, old restriction")
    finally:
        q("/api/auth/session", 204, "DELETE")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() == 0
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    if sys.argv[1:] == ["child"]:
        with ExitStack() as context:
            exercise(context)
    elif sys.argv[1:] == ["api"]:
        api_test()
    elif sys.argv[1:] == ["pinned"]:
        pinned()
    elif sys.argv[1:2] == ["probe"]:
        proxy.PORT = 9108
        proxy.probe(*sys.argv[2:])
    else:
        assert not sys.argv[1:] and os.getpid() != 1
        sp.run(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                "--propagation", "private", sys.executable, "-Bu", __file__, "child"],
               timeout=210, check=True)
