"""Real group session with reserve_panel_ui.cjs, or 'interrupt' in a disposable guest."""
from contextlib import ExitStack
from pathlib import Path
import os
import re
import resource
import subprocess as sp
import sys
import time

import group_reserve_lab as group
from tun_lab import run, ns

DIR = Path("/run/debian-router-agent/group-reserve")
SOCK = DIR / "owner.sock"
API = "/api/network/path/reserve"
group.PROGRAM = [group.pair.AGENT, "group-reserve-panel"]
lab = group.pair.proxy.lab


def isolated(stack):
    fd = os.open(DIR, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lines, servers = group.topology(stack)
        DIR.mkdir(parents=True)
        run("mount", "--no-canonicalize", "--bind", f"/proc/1/fd/{fd}", DIR)
    finally:
        os.close(fd)
    session = group.Session(stack, lines)
    assert SOCK.is_socket() and SOCK.stat().st_mode & 0o777 == 0o660
    print("READY group with no retained grants")
    return session, servers


def observe(session, slot, why):
    session.chosen(slot)
    event = session.state["history"][-1]
    assert event["reason"] == why and event["to"] == "s"+str(session.ids[slot-1])
    print("PASS transition", event["seq"], event["at_ms"], event["to"], why)
    session.traffic(slot)


def exercise(stack):
    s, servers = isolated(stack)
    a, b, control = s.ids
    s.wait(lambda v: v["order"] == [b, a], timeout=110)
    assert not s.state["manual"]
    observe(s, 2, "confirmed")
    control_stream = s.hold("b")
    control_stream(3)
    time.sleep(3)
    lab.stop(servers[2])
    failed = time.monotonic()
    observe(s, 1, "failed_over")
    print("PASS switch seconds", round(time.monotonic()-failed, 3))
    assert any(v != "ok" for v in s.state["outcomes"][str(b)])
    time.sleep(3)
    servers[2] = group.start_node(stack, 2)
    restored = time.monotonic()
    observe(s, 2, "preferred_recovered")
    print("PASS return seconds", round(time.monotonic()-restored, 3))
    # A healthy existing TCP flow keeps its original exit across a pin.
    established = s.hold("a")
    established(2)
    # The browser must wait for this receipt before changing admission.
    assert not s.command()["manual"] and s.state["applied"] == b
    print("READY TCP exchange on 2 before pin", flush=True)
    prior = list(s.state["history"])
    s.wait(lambda v: v["manual"] == a)
    observe(s, 1, "confirmed")
    established(2)
    print("PASS pinned new connections on 1, established TCP still on 2")
    s.wait(lambda v: v["manual"] == 0, timeout=30)
    assert not s.state["applied"] and not s.state["outcomes"]
    observe(s, 2, "confirmed")
    s.wait(lambda v: v["manual"] == a)
    s.wait(lambda v: not v["manual"])
    assert not s.state["applied"] and not s.state["outcomes"]
    print("PASS expiry and explicit release both re-evaluate")
    observe(s, 2, "confirmed")
    s.wait(lambda v: v["order"] == [a, b])
    observe(s, 1, "confirmed")
    assert s.state["history"][:len(prior)] == prior and not s.state["manual"]
    control_stream(3)
    time.sleep(3)
    s.command("revoke", member=b)
    assert s.state["live"] == [a] and s.state["order"] == [a, b]
    control_stream(3)
    s.traffic(0, True)
    time.sleep(7)
    s.stop()
    s.verify()
    print("PASS previous order, journal and independent control preserved, removed server unavailable")


def interruptions(stack):
    s, _ = isolated(stack)
    import fcntl
    fd = os.open(DIR, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("missing exclusive owner")
    finally:
        os.close(fd)
    s.wait(lambda v: v["manual"] != 0, timeout=45)
    s.chosen(2)
    s.traffic(2)
    s.proc.kill()
    assert s.proc.wait(4) == -9
    lab.wait_for(lambda: not re.search(":27(11|12|13)[0-3] ", ns(group.SPACE, "ss", "-ltun")))
    assert len(ns("a", sys.executable, "-Bu", group.__file__, "client", "0").splitlines()) == 4
    s.verify()
    assert SOCK.is_socket()
    # The SIGKILL left the old socket behind. Only this exclusive owner
    # should reclaim a refused socket, without help from the harness.
    new = group.Session(stack, s.lines)
    assert not new.state["manual"] and not new.state["applied"] and not new.state["history"]
    new.wait(lambda v: v["order"] == [new.ids[1], new.ids[0]])
    new.chosen(2)
    new.traffic(2)
    new.stop()
    print("PASS owner interruption, empty restart and independent decision")


def topology_overview(stack):
    session, servers = isolated(stack)
    observe(session, 1, "confirmed")
    time.sleep(3)
    lab.stop(servers[1])
    observe(session, 2, "failed_over")
    time.sleep(4)
    servers[1] = group.start_node(stack, 1)
    observe(session, 1, "preferred_recovered")
    time.sleep(3)
    session.stop()
    session.verify()


def read_overview():
    from regression_lab import authenticated, guard
    guard()
    q = authenticated()
    try:
        # The child independently checks the selected destination with
        # actual traffic. Match the panel and summary from the same owner.
        for slot, expected in ((0, "primary"), (1, "backup"), (0, "primary")):
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                view = q("/api/dashboard/overview")
                sources = view["sources"]
                assert "group" not in view and "profile" not in view and "outcomes" not in view
                assert sources["vpn"]["state"] == "off" and sources["guard"]["state"] == "off"
                row = sources["reserve"]
                if row["state"] == expected and row["fresh"]:
                    assert 0 < row["ttl_seconds"] <= 5 and row["source"] == "group"
                    owner = q(API, 200, "POST", {"action": "read"})
                    if owner["applied"] == owner["order"][slot]:
                        print("PASS group overview and actual owner", expected)
                        break
                time.sleep(.45)
            else:
                raise RuntimeError("group state not observed", expected)
    finally:
        q("/api/auth/session", 204, "DELETE")


def api_interrupt():
    from regression_lab import authenticated, guard
    guard()
    q = authenticated()
    def read():
        return q(API, 200, "POST", {"action": "read"})
    try:
        time.sleep(1)
        st = read()
        old = st["revision"]
        a, b = st["order"]
        v = dict(st["settings"], first=b, up=2)
        req = dict(action="review", revision=old, settings=v)
        plan = q(API, 200, "POST", req)
        assert [x["to"] for x in plan["preview"]] == [f"s{b}", f"s{a}", f"s{b}", "block"]
        req.update(action="save", receipt=plan["receipt"], expires=plan["expires"], confirm=True)
        q(API, 409, "PUT", dict(req, settings=dict(v, pause=5)))
        q(API, 400, "PUT", dict(req, confirm=False))
        q(API, 400, "PUT", dict(req, direct=True))
        q(API, 409, "PUT", dict(action="pin", member=max(a, b)+1, seconds=60, revision=old, confirm=True))
        assert read()["revision"] == old
        # A truncated frame must be discarded at both boundaries.
        import socket
        with socket.socket(socket.AF_UNIX) as c:
            gid = os.getegid()
            os.setegid(DIR.stat().st_gid)
            try:
                c.connect(str(SOCK))
            finally:
                os.setegid(gid)
            c.sendall(b'\x01{"action":"save","confirm":true,')
            c.shutdown(socket.SHUT_WR)
            assert not c.recv(1)
        assert read()["revision"] == old
        print("PASS read-only review, malformed frame, missing consent, unowned and altered choices")
        pin = dict(action="pin", member=b, seconds=60, revision=old, confirm=True)
        live = q(API, 200, "PUT", pin)
        retry = q(API, 200, "PUT", pin)
        assert live["until_ms"] == retry["until_ms"] and retry["revision"] == live["revision"]
        q(API, 409, "PUT", req)
        time.sleep(6)
        for _ in range(120):
            try:
                now = read()
            except AssertionError as e:
                if e.args[0][2] != 503:
                    raise
            else:
                if now["revision"] != live["revision"]:
                    break
            time.sleep(.15)
        else:
            raise AssertionError("fresh session missing")
        assert not now["manual"] and not now["applied"] and not now["history"] and not now["outcomes"]
        q(API, 409, "PUT", pin)
        a, b = now["order"]
        req = dict(action="review", revision=now["revision"], settings=dict(v, first=b))
        view = q(API, 200, "POST", req)
        req.update(action="save", receipt=view["receipt"], expires=view["expires"], confirm=True)
        saved = q(API, 200, "PUT", req)
        assert saved["order"] == [b, a] and not saved["manual"]
    finally:
        q("/api/auth/session", 204, "DELETE")


def main():
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    args = sys.argv[1:]
    if args and args[0] == "--child":
        assert os.getpid() == 1
        with ExitStack() as stack:
            scenario = {"interrupt": interruptions, "overview": topology_overview}
            scenario.get(args[-1], exercise)(stack)
        return
    assert args in ([], ["interrupt"], ["overview"]) and os.getpid() != 1
    assert not DIR.exists() and not DIR.is_symlink()
    owner = DIR.parent.stat()
    assert owner.st_uid == 0 and owner.st_gid and owner.st_mode & 0o777 == 0o750 and not DIR.parent.is_symlink()
    if args:
        from regression_lab import guard
        guard()
    assert sp.run(group.PROGRAM, input=b"", capture_output=True).returncode
    DIR.mkdir()
    try:
        os.chown(DIR, 0, owner.st_gid)
        os.chmod(DIR, 0o750)
        with sp.Popen(["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                       "--propagation", "private", sys.executable, "-Bu", __file__, "--child", *args]) as proc:
            try:
                lab.wait_for(SOCK.exists)
                if args == ["interrupt"]:
                    api_interrupt()
                if args == ["overview"]:
                    read_overview()
                # The default browser driver runs outside this process.
                code = proc.wait(timeout=230)
                assert code == 0, code
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
    finally:
        if SOCK.is_socket():
            SOCK.unlink()
        DIR.rmdir()
    print("PASS group namespace gone")


if __name__ == "__main__":
    main()
