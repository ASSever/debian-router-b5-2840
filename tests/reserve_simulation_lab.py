"""Replay synthetic, timestamped cases on the installed agent. No network writes."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess as sp
import sys

CLI = ["/opt/debian-router-b5-2840/current/router-agent", "transparent", "simulate"]
POLICY = dict(scope="server", generation=7, protocol="tcp", family=4, allow_direct=False,
              down=2, up=3, ttl_ms=5000, cooldown_ms=5000, **{"return": "prefer"},
              order=[dict(id="alpha", kind="proxy"), dict(id="beta", kind="proxy")])
LEGACY = dict(policy=dict(order=["proxy", "direct"], down=2, up=3, cooldown_seconds=4,
                          interval_seconds=1, server_name="proxy.lab.test", fail="block",
                          **{"return": "prefer"}), samples=[dict(proxy=True, direct=True)]*3)


def invoke(request, *, legacy=False, deny=False, unprivileged=False):
    data = request if isinstance(request, bytes) else json.dumps(request).encode()
    drop = dict(user=65534, group=65534, extra_groups=[]) if unprivileged else {}
    p = sp.run(CLI if legacy else CLI + ["ids"], input=data, capture_output=True, timeout=5, **drop)
    if deny:
        assert p.returncode and not p.stdout
        if unprivileged:
            assert b"root_required" in p.stderr
        return
    assert not p.returncode and not p.stderr, p.stderr
    return json.loads(p.stdout)


def sample(seq, a="up", b="up", **extra):
    item = dict(seq=seq, at_ms=seq*1000, generation=7, family=4, protocol="tcp", action="sample",
                sampled_ms=seq*1000, states=dict(alpha=a, beta=b))
    item.update(extra)
    return item


def event(seq, action, **extra):
    return dict(seq=seq, at_ms=seq*1000, generation=7, action=action, **extra)


def cases():
    # The timelines below are the reference, not a second invocation of the model.
    start = [sample(i) for i in [1, 2, 3]]
    outage = start + [sample(4, "down"), sample(5, "down")]
    recovery = outage + [sample(i) for i in [6, 7, 8, 9, 10]]
    yield "prefer", POLICY, recovery, "--aabbbbba", ["confirmed", "failed_over", "preferred_recovered"]
    yield "sticky", dict(POLICY, **{"return": "sticky"}), recovery, "--aabbbbbb", ["confirmed", "failed_over"]
    yield "alternate", POLICY, start + [sample(i, "down" if i % 2 == 0 else "up")
                                          for i in range(4, 14)], "--a"+"a"*10, ["confirmed"]
    yield "unconfirmed", POLICY, [sample(i, "up", "unknown") for i in range(1, 4)] + [
        sample(4, "down"), sample(5, "down"), sample(6, "down")], "--aa-b", [
            "confirmed", "no_confirmed_path", "confirmed"]
    yield "none", POLICY, start + [sample(4, "down", "down"), sample(5, "down", "down"),
                                   sample(6, "unknown", "unknown")], "--aa--", ["confirmed", "no_confirmed_path"]
    yield "repeat", POLICY, start + [sample(4, "down"), sample(4, "down"),
        sample(5, "down", sampled_ms=4000), sample(6, "down", generation=6),
        sample(7, "down"), sample(7, "down")], "--aaaaabb", ["confirmed", "failed_over"]
    yield "restart", POLICY, outage + [event(6, "restart"), sample(7, sampled_ms=5000),
        sample(8), sample(9), sample(10)], "--aab----a", ["confirmed", "failed_over", "restarted", "confirmed"]
    yield "ttl", POLICY, start + [event(7, "tick"), event(8, "tick"),
        sample(9, sampled_ms=4000), sample(10)], "--aa---", ["confirmed", "expired"]
    yield "manual", POLICY, start + [event(4, "pin", target="beta", until_ms=7000),
        sample(5), sample(6), event(7, "tick"), sample(8),
        event(9, "pin", target="beta", until_ms=15000), event(10, "clear"),
        sample(11)], "--abbb-ab-a", ["confirmed", "pinned", "pin_expired", "confirmed",
                                     "pinned", "pin_cleared", "confirmed"]
    yield "pinned-down", POLICY, start + [event(4, "pin", target="beta", until_ms=13000),
        sample(5, "up", "down"), sample(6, "up", "down"), sample(7), sample(8), sample(9)], \
        "--abb---b", ["confirmed", "pinned", "pin_unavailable", "pinned"]
    route = deepcopy(POLICY)
    route.update(scope="route", family=6, protocol="udp")
    route["order"][0]["kind"] = "wireguard"
    yield "route4", dict(route, family=4, generation=1), [
        dict(item, protocol="udp", generation=1) for item in recovery], \
        "--aabbbbba", ["confirmed", "failed_over", "preferred_recovered"]
    yield "route6", route, [dict(item, protocol="udp", family=6) for item in recovery], \
        "--aabbbbba", ["confirmed", "failed_over", "preferred_recovered"]


def check_state():
    # Compare all static rules and every route, ignoring only moving expiry counters.
    digest = sha256()
    for af in ["-4", "-6"]:
        digest.update(sp.check_output(["ip", af, "rule", "show"]))
        routes = json.loads(sp.check_output(["ip", "-j", af, "route", "show", "table", "all"]))
        for row in routes:
            for field in ("expires", "used", "age"):
                row.pop(field, None)
        digest.update(json.dumps(routes, sort_keys=True).encode())
    digest.update(sp.check_output(["nft", "-s", "list", "ruleset"]))
    history = Path("/var/lib/debian-router-agent/path-history.json")
    if history.exists():
        digest.update(str(history.stat().st_mtime_ns).encode())
        digest.update(history.read_bytes())
    return digest.digest()


def run(legacy_only=False):
    assert os.geteuid() == 0 and __debug__
    before = check_state()
    assert invoke(LEGACY, legacy=True)["new_flows"] == "proxy"
    req = dict(policy=POLICY, events=[sample(1)])
    if legacy_only:
        invoke(req, deny=True)
        assert before == check_state()
        print("PASS old simulator, ids absent, history/routes/rules unchanged")
        return
    digest = sha256()
    total = changes = 0
    for name, policy, events, expected, reasons in cases():
        body = dict(policy=policy, events=events)
        trace = invoke(body)
        assert trace == invoke(body) and trace["policy"] == policy
        frames = trace["frames"]
        series = "".join({"block": "-", "alpha": "a", "beta": "b"}[f["selected"]] for f in frames)
        assert series == expected, (name, expected, series)
        history = trace["history"]
        assert [x["reason"] for x in history] == reasons, (name, history)
        previous = "block"
        index = 0
        for e, frame in zip(events, frames, strict=True):
            current = frame["selected"]
            assert frame["seq"] == e["seq"]
            if current != "block":
                assert frame["fresh_until_ms"] > frame["at_ms"]
            if current != previous:
                assert history[index] == dict(seq=e["seq"], at_ms=e["at_ms"], reason=reasons[index],
                                              **{"from": previous, "to": current})
                previous = current
                index += 1
        assert index == len(history)
        total += len(events)
        changes += index
        digest.update(json.dumps(trace, sort_keys=True).encode())
        print("PASS reserve", name, series, "at", [t["at_ms"] for t in history])
    for key, value in [("up", 0), ("ttl_ms", 0), ("return", "auto"), ("cooldown_ms", -1),
                       ("order", POLICY["order"][:1]*2), ("family", 5)]:
        invoke(dict(req, policy=dict(POLICY, **{key: value})), deny=True)
    for kind in ("direct", "zapret"):
        order = [POLICY["order"][0], dict(id="beta", kind=kind)]
        invoke(dict(req, policy=dict(POLICY, order=order, scope="route")), deny=True)
    for e in [sample(1, family=6), sample(1, protocol="udp"), sample(1, states=dict(alpha="up")),
              sample(1, sampled_ms=1001), event(1, "pin", target="direct", until_ms=4000)]:
        invoke(dict(req, events=[e]), deny=True)
    invoke(req, deny=True, unprivileged=True)
    invoke(dict(req, events=[sample(1)]*129), deny=True)
    invoke(b" "*65537, deny=True)
    invoke(b'{"events":[],' + json.dumps(req).encode()[1:], deny=True)
    assert before == check_state()
    assert invoke(LEGACY, legacy=True)["new_flows"] == "proxy"
    assert before == check_state()
    print("PASS reference", total, changes, digest.hexdigest(), "history/routes/rules unchanged")


if __name__ == "__main__":
    assert sys.argv[1:] in ([], ["legacy"])
    run(bool(sys.argv[1:]))
