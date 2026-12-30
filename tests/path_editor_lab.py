"""Run one isolated live editor session. No host routing, DNS or link changes.

Run as root under a bounded systemd unit. Drive the four approved revisions
with path_editor_ui.cjs, or use 'api' in the disposable regression guest.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import resource
import subprocess as sp
import sys
import time

import path_domains_lab as dns
import path_sources_lab as lab
from tun_lab import TARGET, run, ns, spawn

DIR = Path("/run/debian-router-agent/path-editor")
SOCK = DIR / "owner.sock"
TABLE = "b5_editor"
API = "/api/network/path/editor"
A = ["192.0.2.100", "2001:db8:1::100"]
B = ["192.0.2.40", "2001:db8:1::40"]
EMPTY = dict(groups=[], aliases=[], rules=[])


def generation():
    meta = json.loads(run("nft", "-j", "list", "set", "inet", TABLE, "generation"))["nftables"]
    return next(row["set"]["elem"][0] for row in meta if "set" in row)


def facts():
    s = lab.example()
    for profile in s["profiles"]:
        profile["id"] = profile["kind"]
    s["rules"] = []
    m = s["sources"]
    m["observations"] = lab.observe("blue", lab.A, A, leased=False) + lab.observe("blue", lab.B, B, leased=False)
    m["groups"] = []
    replies = [r for client in ("a", "b") for name in (dns.ENTRY, dns.ADJACENT) for r in dns.both(client, name)]
    s["dns"] = dict(mode="managed", complete=True, replies=replies, targets=TARGET + dns.OTHER)
    m["at"] = int(time.time())
    return json.dumps(s) + "\n"


def sandbox(stack):
    fd = os.open(DIR, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lab.sandbox()
        DIR.mkdir(parents=True)
        run("mount", "--no-canonicalize", "--bind", f"/proc/1/fd/{fd}", DIR)
    finally:
        os.close(fd)
    for client, ips in [("a", A), ("b", B)]:
        lab.configure(client, ips, [dns.DNS, "2001:db8:1::1"])
    for ip in dns.OTHER:
        ns("server", "ip", "addr", "add", *lab.address(ip), "dev", "peer")
    for ip in TARGET + dns.OTHER:
        for proto in ("tcp", "udp"):
            spawn(stack, "server", sys.executable, "-B", lab.__file__, "echo", ip, proto)
    dns.ALIAS_TTL = 20
    dns.serve(stack, TARGET)
    initial = facts()
    # Do not publish an API or install a hook with no parent namespace proof.
    result = sp.run([lab.AGENT, "path-editor"], text=True, input=initial,
                    capture_output=True, timeout=5)
    assert result.returncode and not SOCK.exists() and TABLE not in run("nft", "list", "tables")
    child = sp.Popen([lab.AGENT, "path-editor"], text=True, stdin=sp.PIPE, pass_fds=(3,))
    stack.callback(lab.stop, child)
    child.stdin.write(initial)
    child.stdin.flush()
    lab.wait_for(SOCK.exists)
    assert child.poll() is None
    lab.wait_for(lambda: TABLE in run("nft", "list", "tables"))
    assert generation() == 0
    run("nft", "delete", "table", "inet", "b5_sources")
    return child


def exercise(stack, crash):
    child = sandbox(stack)
    def check(client, targets, allow):
        mac, pair = (lab.A, A) if client == "a" else (lab.B, B)
        lab.check(lab.example(), client, mac, pair, allow, "selected" if allow else "blocked",
                  False, targets=targets, table=TABLE)

    print("READY editor closed by default")
    check("a", TARGET, False)
    start = time.monotonic()
    updated = start
    while generation() < 3 and time.monotonic() - start < 170:
        assert child.poll() is None
        if time.monotonic() - updated > 5:
            child.stdin.write(facts())
            child.stdin.flush()
            updated = time.monotonic()
        time.sleep(.15)
    assert generation() == 3
    if crash:
        # Only in the throw-away guest. A failed tail must not clear permits.
        batch = ("flush set inet b5_editor allow4\nflush set inet b5_editor allow6\n"
                 "delete element inet b5_editor generation { 3 }\n"
                 "delete element inet b5_editor generation { 2 }\n")
        assert sp.run(["nft", "-f", "-"], text=True, input=batch, stderr=sp.DEVNULL).returncode
        assert generation() == 3
    check("a", TARGET, True)
    check("b", dns.OTHER, True)
    check("b", TARGET, False)
    check("a", dns.OTHER, False)
    # Independent use of the original simulator with the two rule orders.
    sample, planned = json.loads(facts()), policy()
    sample["sources"]["groups"] = planned["groups"]
    sample["rules"] = [dict(r, zone="lan", priority=i) for i, r in enumerate(planned["rules"], 1)]
    if not crash:
        sample["rules"][0]["protocol"] = "tcp"
    for client, ips, mac in [("a", A, lab.A), ("b", B, lab.B)]:
        for targets in (TARGET, dns.OTHER):
            for src, dst in zip(ips, targets, strict=True):
                for protocol in ("tcp", "udp"):
                    sample["packet"].update(source=src, mac=mac, destination=dst, protocol=protocol)
                    d = lab.forecast(sample)
                    want = (("r2" if crash or protocol == "tcp" else "r1") if targets == TARGET else None)
                    if client == "b":
                        want = "r4" if targets == TARGET else "r3"
                    assert d["valid"] and d.get("rule") == want
                    assert d["path"] == ("block" if want in (None, "r4") else "direct")
    print("PASS 16 agent forecasts, two destinations and reciprocal denials")
    if crash:
        child.kill()
        child.wait(timeout=3)
    time.sleep(23)
    check("a", TARGET, False)
    check("b", dns.OTHER, False)
    if crash:
        print("PASS agent killed, expired grants denied")
        return
    while generation() == 3 and time.monotonic() - start < 230:
        assert child.poll() is None
        time.sleep(.2)
    assert generation() == 4
    check("a", TARGET, False)
    check("b", dns.OTHER, False)
    assert generation() == 4
    print("PASS TTL withdrawal and explicit empty generation")


def card_session(stack):
    """Drive with device_actions_ui.cjs. No change outside the editor session."""
    child = sandbox(stack)

    def verify(client, allow):
        mac, pair = (lab.A, A) if client == "a" else (lab.B, B)
        lab.check(lab.example(), client, mac, pair, allow, "selected" if allow else "blocked",
                  False, targets=TARGET, table=TABLE)

    def await_generation(expected):
        start = time.monotonic()
        updated = start
        while generation() == expected - 1 and time.monotonic() - start < 85:
            assert child.poll() is None
            if time.monotonic() - updated > 4:
                child.stdin.write(facts())
                child.stdin.flush()
                updated = time.monotonic()
            time.sleep(.15)
        assert generation() == expected

    verify("a", False)
    verify("b", False)
    print("READY cards baseline closed")
    await_generation(1)
    verify("a", True)
    verify("b", False)
    assert generation() == 1
    print("PASS selected client only")
    await_generation(2)
    verify("a", False)
    verify("b", False)
    assert generation() == 2
    print("PASS explicit removal and baseline traffic")


def policy():
    def rule(idx, source, dest, target="direct"):
        return dict(id="r" + str(idx), source=source, destination=dest, protocol="any", profile=target)
    return dict(aliases=[], groups=[dict(id="g1", name="Both", members=lab.KEYS),
                                    dict(id="g2", name="Second", members=lab.KEYS[1:])],
                rules=[rule(2, "device:" + lab.KEYS[0], dns.ENTRY), rule(1, "group:g1", dns.ENTRY),
                       rule(3, "group:g2", dns.ADJACENT), rule(4, "group:g2", dns.ENTRY, "block")])


def api_test():
    from regression_lab import guard, authenticated
    guard()
    q = authenticated()
    def read():
        return q(API, 200, "POST", {"mode": "read"})
    def review(st, p):
        return dict(mode="review", revision=st["revision"], policy=p)
    def apply(st, p):
        req = review(st, p)
        plan = q(API, 200, "POST", req)
        assert plan["revision"] == st["revision"] and read()["generation"] == st["generation"]
        req.update(mode="apply", receipt=plan["receipt"], confirm=True)
        if plan["shared"]:
            q(API, 409, "PUT", req)
            req["shared"] = True
        got = q(API, 200, "PUT", req)
        assert q(API, 200, "PUT", req)["generation"] == got["generation"] == st["generation"] + 1
        return got
    try:
        initial = read()
        assert initial["generation"] == 0 and initial["policy"] == EMPTY
        alias = apply(initial, dict(EMPTY, aliases=["outside"]))
        old = review(alias, policy())
        st = apply(alias, EMPTY)
        q(API, 409, "POST", old)
        invalid = policy()
        invalid["rules"][0]["profile"] = "outside"
        q(API, 400, "POST", review(st, invalid))
        plan = policy()
        draft = q(API, 200, "POST", review(st, plan))
        assert draft["forecast"][0]["matches"] == ["r2", "r1"]
        assert draft["forecast"][0]["rule"] == "r2"
        result = apply(st, plan)
        assert result["generation"] == 3
        print("PASS typed editor, replays, no read mutation, stale tab, removed alias and group consent")
    finally:
        q("/api/auth/session", 204, "DELETE")


def main():
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    args = sys.argv[1:]
    if args and args[0] == "--child":
        with ExitStack() as stack:
            if args[1:] == ["card"]:
                card_session(stack)
            else:
                exercise(stack, "api" in args)
        return
    assert args in ([], ["api"], ["card"]) and os.getpid() != 1
    assert not DIR.exists() and not DIR.is_symlink()
    owner = DIR.parent.stat()
    assert owner.st_uid == 0 and owner.st_gid and owner.st_mode & 0o777 == 0o750 and not DIR.parent.is_symlink()
    if args == ["api"]:
        from regression_lab import guard
        guard()
    fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    assert fd == 3
    DIR.mkdir()
    try:
        os.chown(DIR, 0, owner.st_gid)
        os.chmod(DIR, 0o750)
        with sp.Popen(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                       "--propagation", "private", sys.executable, "-Bu", __file__, "--child", *args],
                      pass_fds=(fd,)) as proc:
            try:
                lab.wait_for(SOCK.exists)
                if args == ["api"]:
                    time.sleep(2)
                    api_test()
                assert proc.wait(timeout=255) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
    finally:
        os.close(fd)
        if SOCK.is_socket():
            SOCK.unlink()
        DIR.rmdir()
    print("PASS editor namespace gone")


if __name__ == "__main__":
    main()
