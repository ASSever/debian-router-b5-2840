#!/usr/bin/env python3
"""Exercise the installed configuration API in a disposable Debian KVM.

Requires the stage67 fixtures and an independent external WAN observer.
Use reboot only with the external reboot and after-boot checks prepared.
"""
import argparse
import copy
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import time

import foundation_vm as x
import linked_network_vm as linked

HOST = "router.home.arpa"
JOURNAL = Path("/var/lib/debian-router-operations")
MARK = x.PRIVATE / "file-reboot"
PREFIX = "/api/config/"


def request(client, action, body=None, headers=None, expected=(200,)):
    head, raw = client("GET" if body is None else "POST", PREFIX + action,
                       None if body is None else json.dumps(body).encode(), headers=headers,
                       expected=expected)
    assert head["Cache-Control"] == "no-store"
    return head, json.loads(raw)


def exported(client):
    return request(client, "export", headers={"X-Router-Export": "1"})[1]


def form(**args):
    return dict(password=(x.PRIVATE / "fixture-admin").read_text(), confirm=True, **args)


def apply(client, target, tag, expected=(202,)):
    payload = form(format="json", document=json.dumps(target))
    return request(client, "apply", payload, {"If-Match": tag}, expected)[1]


def status(client, key=""):
    return request(client, "operation", headers={"X-Router-Operation": key} if key else {})[1]


def preview(client, target):
    head, plan = request(client, "compare", target)
    assert plan["rows"] and head["ETag"] == '"' + plan["receipt"] + '"'
    return head["ETag"]


def logout(client):
    client("DELETE", "/api/auth/session", expected=(200, 204))
    client("GET", PREFIX + "operation", expected=(401,))


def probe(prefix):
    x.probe(prefix)
    # Positive control at the destination and no inbound path to a LAN listener.
    with linked.listener(x.CLIENT, 18066):
        linked.flow(x.CLIENT, prefix + ".100", 18066, True)
        linked.flow(linked.WAN, "100.76.10.100", 18065, False)


def wait_status(client, key, stage):
    for _ in range(25):
        _, state = request(client, "operation", headers={"X-Router-Operation": key}, expected=(200, 409))
        if state.get("error"):
            assert state["error"] in ("configuration_busy", "snapshot_busy")
        if state.get("stage") == stage:
            return state
        time.sleep(0.5)
    raise AssertionError("wrong final state")


def lan_session(gateway, decide):
    # A fresh TLS socket and a new cookie jar on the LAN. No session
    # credentials in argv, the URL, the fixture record or diagnostics.
    tls = ssl.create_default_context(cafile=str(x.PRIVATE / "lan.crt"))
    cookie = None

    def send(method, path, body=None, expected=(200,)):
        nonlocal cookie
        c = http.client.HTTPSConnection(HOST, 8443, timeout=40, context=tls)
        with open("/proc/self/ns/net") as net, open("/run/netns/stage67-lan") as lan:
            os.setns(lan.fileno(), os.CLONE_NEWNET)
            try:
                raw = socket.create_connection((gateway, 8443), timeout=40)
                c.sock = tls.wrap_socket(raw, server_hostname=HOST)
            finally:
                os.setns(net.fileno(), os.CLONE_NEWNET)
        headers = {"Content-Type": "application/json", "Origin": "https://" + HOST + ":8443"}
        if cookie:
            headers["Cookie"] = cookie
        try:
            c.request(method, path, None if body is None else json.dumps(body).encode(), headers)
            r = c.getresponse()
            data = r.read()
            if r.status not in expected:
                raise RuntimeError("LAN API", path, r.status)
            if path == "/api/auth/login":
                cookie = r.getheader("Set-Cookie").split(";")[0]
            return json.loads(data) if data else None
        finally:
            c.close()

    send("POST", "/api/auth/login", {"password": form()["password"]})
    try:
        return decide(send)
    finally:
        for _ in range(25):
            result = send("DELETE", "/api/auth/session", expected=(204, 200, 409))
            if result is None or not result.get("error"):
                break
            time.sleep(0.5)
        send("GET", PREFIX + "operation", expected=(401,))


def readback(send, key):
    state = send("GET", PREFIX + "operation")
    assert state["id"] == key and state["verified"] and state["stage"] == "waiting"
    assert state["panel"] == "https://router.home.arpa:8443/"
    assert len(state["proof"]) == 64
    return state


def confirm(client, pending, prefix):
    key = pending["id"]
    gateway = prefix + ".1"
    assert pending["gateway"] == gateway
    probe(prefix)
    local = status(client, key)
    assert local["verified"] and "proof" not in local

    def decide(send):
        state = readback(send, key)
        payload = form(id=key, proof=state["proof"], client_verified=True)
        result = send("POST", PREFIX + "confirm", payload)
        assert result["id"] == key and result["stage"] == "confirmed"
        assert send("POST", PREFIX + "confirm", payload)["stage"] == "confirmed"
        return result

    final = lan_session(gateway, decide)
    assert status(client, key)["stage"] == "confirmed"
    assert not x.ACTIVE.exists() and not (JOURNAL / "scratch").exists()
    x.check_access()
    print("PASS fresh LAN TLS, login, owner readback, confirmed once", prefix, final["revision"])


def changed(base, move=True):
    target = copy.deepcopy(base)
    if move:
        target = x.subnet({"candidate": target})["candidate"]
    s = target["sections"]
    assert s["services"]["schedule"]["keep"] == 7
    s["services"]["schedule"]["keep"] = 6
    s["network"]["dns"]["router_only"] = True
    return target


def preflight(client, base):
    def evidence():
        return {p: p.read_bytes() if p.exists() else None for p in (
            JOURNAL / "decisions", x.ACTIVE, x.LAN, x.WAN,
            Path("/var/lib/debian-router-b5-2840/archive-schedule.json"))}

    before = evidence()
    assert before[x.ACTIVE] is None
    local = copy.deepcopy(base)
    local["sections"]["services"]["schedule"]["keep"] = 6
    unsupported = copy.deepcopy(local)
    unsupported["sections"]["services"]["system"]["hostname"] = "test-candidate"
    for target, result in ((base, None), (local, "ready"), (changed(base), "ready"),
                           (unsupported, "unsupported")):
        head, plan = request(client, "compare", target, {"X-Router-Plan": "1"})
        assert head.get("X-Router-Plan") == result
        assert bool(plan["rows"]) == bool(result)
        assert before == evidence() and exported(client) == base
    print("PASS panel preflight, mixed, blocked, empty and unchanged sources")


def cycle(client, base):
    target = changed(base)
    tag = preview(client, target)
    other = preview(client, changed(base, False))
    assert apply(client, target, other, (412,))["error"] == "preview_stale"
    pending = apply(client, target, tag)
    key = pending["id"]
    assert pending["stage"] == "waiting" and sorted(pending["classes"]) == ["dns", "lan", "schedule"]
    assert apply(client, target, tag)["id"] == key
    assert apply(client, target, other, (409,))["error"] == "configuration_busy"
    assert request(client, "confirm", form(id=key, proof="0"*64, client_verified=True),
                   expected=(409,))[1]["error"] == "readback_required"
    confirm(client, pending, x.ALT)
    assert target == exported(client)
    assert not request(client, "compare", target)[1]["rows"]
    assert apply(client, target, tag, (200,))["stage"] == "confirmed"
    reverse = apply(client, base, preview(client, base))
    assert int(reverse["revision"]) > int(pending["revision"])
    confirm(client, reverse, x.BASE)
    assert exported(client) == base
    assert apply(client, changed(base, False), other, (412,))["error"] == "preview_stale"
    print("PASS same ID, distinct receipt, blocked stale form, empty diff and original export")


def cancel(client, base):
    original = linked.original()
    target = changed(base, False)
    tag = preview(client, target)
    # Deliberately discard the first response. Only the retry supplies
    # the operator's ID. Check it against the actual durable decision.
    apply(client, target, tag)
    key = status(client)["id"]
    ledger = x.ACTIVE.read_bytes()
    again = apply(client, target, tag)
    assert again["id"] == key and x.ACTIVE.read_bytes() == ledger
    probe(x.BASE)
    state = request(client, "cancel", form(id=key))[1]
    assert state["stage"] == "rolled-back" and state["reason"] == "cancelled"
    assert request(client, "cancel", form(id=key))[1]["stage"] == state["stage"]
    assert apply(client, target, tag, (200,))["stage"] == "rolled-back"
    assert int(state["revision"]) == int(again["revision"])
    assert exported(client) == base and original == linked.original()
    probe(x.BASE)
    print("PASS lost result, duplicate, stable pending bytes, cancellation and repeated lookup")


def interrupt(stage, action, transfer=False):
    # Only in the disposable KVM. Interrupt exactly the installed
    # coordinator worker, never PID 1, the API server or a network owner.
    import signal
    import threading

    args = ([b"transfer", b"restore", b"--confirm"] if transfer
            else [b"config-rehearsal", b"file-worker"])
    command = b"\0".join([os.fsencode(x.CURRENT / "router-api"), *args, b""])
    stopped = []
    done = threading.Event()
    dns = linked.STATE / "lan-dns-settings.json"
    old = dns.read_bytes() if dns.exists() else None

    def watch():
        exe = (x.CURRENT / "router-api").resolve()
        worker = None
        while not done.wait(0.001):
            if worker is not None and not worker.exists():
                worker = None
            if worker is None:
                for p in Path("/proc").glob("[0-9]*/cmdline"):
                    try:
                        if p.read_bytes() == command:
                            worker = p.parent
                            break
                    except (ProcessLookupError, FileNotFoundError):
                        pass
                if worker is None:
                    time.sleep(0.01)
                    continue
            try:
                j = json.loads(x.ACTIVE.read_bytes())["Body"]
                if j["Stage"] != stage or stage == "applying" and (not dns.exists() or dns.read_bytes() == old):
                    continue
                fd = os.pidfd_open(int(worker.name))
                try:
                    if (worker / "exe").resolve() == exe and (worker / "cmdline").read_bytes() == command:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        stopped.append(j["ID"])
                        return
                finally:
                    os.close(fd)
            except (ProcessLookupError, FileNotFoundError):
                if not worker.exists():
                    worker = None

    thread = threading.Thread(target=watch)
    thread.start()
    try:
        if transfer:
            assert action() == {}
        else:
            assert action()["error"] == "operation_unknown"
    finally:
        done.set()
        thread.join(5)
    assert len(stopped) == 1
    return stopped[0]


def recover(key, outcome):
    cmd = [*x.PREFIX[:-1], "file", "recover", key]
    assert json.loads(x.run(*cmd))["stage"] == outcome
    assert json.loads(x.run(*cmd))["stage"] == outcome
    assert not x.ACTIVE.exists() and not (JOURNAL / "scratch").exists()
    assert not Path("/etc/systemd/system/debian-router-trial-" + key + ".service").exists()


def faults(client, base):
    target = changed(base, False)
    original = linked.original()
    schedule = Path("/var/lib/debian-router-b5-2840/archive-schedule.json")
    previous = schedule.read_bytes() if schedule.exists() else None
    for stage in ("arming", "applying"):
        tag = preview(client, target)
        key = interrupt(stage, lambda: apply(client, target, tag, (503,)))
        assert json.loads(x.ACTIVE.read_bytes())["Body"]["Stage"] == stage
        assert (schedule.read_bytes() if schedule.exists() else None) == previous
        assert (linked.original() == original) == (stage == "arming")
        recover(key, "rolled-back")
        assert exported(client) == base and original == linked.original()
        probe(x.BASE)
        print("PASS interrupted", stage, "and recovered twice")

    pending = apply(client, target, preview(client, target))
    key = pending["id"]
    probe(x.BASE)

    def decide(send):
        state = readback(send, key)
        payload = form(id=key, proof=state["proof"], client_verified=True)
        assert interrupt("confirmed", lambda: send("POST", PREFIX + "confirm", payload, (503,))) == key

    lan_session(x.BASE + ".1", decide)
    recover(key, "confirmed")
    assert status(client, key)["stage"] == "confirmed" and exported(client) == target
    assert apply(client, base, preview(client, base))["stage"] == "waiting"
    confirm(client, status(client), x.BASE)
    assert exported(client) == base
    print("PASS durable decision survived interruption, original values restored")


def reservation(client, base):
    assert not base["sections"]["network"]["reservations"]["items"]
    target = copy.deepcopy(base)
    section = target["sections"]
    section["services"]["schedule"]["keep"] = 6
    section["lan"].update(pool_start=x.BASE+".110", pool_end=x.BASE+".111")
    row = dict(id="host-525400640014", mac=linked.MAC, address=x.BASE+".100")
    section["network"]["reservations"]["items"] = [row]
    pending = apply(client, target, preview(client, target))
    confirm(client, pending, x.BASE)
    assert exported(client) == target
    reverse = copy.deepcopy(base)
    reverse["sections"]["network"]["reservations"].update(delete=[row["id"]], destructive=True)
    confirm(client, apply(client, reverse, preview(client, reverse)), x.BASE)
    assert exported(client) == base
    assert not (x.LAN.parent / "20-router-dhcp.hosts").read_bytes()
    print("PASS DHCP reserved address outside the dynamic pool, removed by ID")
    # Service-only plans must never touch a network file or revision.
    network = linked.original()
    netlog = linked.STATE / "network-transaction.json"
    prior = netlog.read_bytes()
    service = copy.deepcopy(base)
    service["sections"]["services"]["schedule"]["keep"] = 6
    confirm(client, apply(client, service, preview(client, service)), x.BASE)
    assert exported(client) == service
    confirm(client, apply(client, base, preview(client, base)), x.BASE)
    assert netlog.read_bytes() == prior and linked.original() == network and exported(client) == base
    print("PASS service-only change and reverse, network revision untouched")


def marker(key, base):
    assert not MARK.exists()
    with MARK.open("x") as f:
        json.dump(dict(id=key, boot=linked.BOOT.read_text(), digest=digest(base)), f)


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def reboot_result(client, base):
    before = json.loads(MARK.read_text())
    assert before["boot"] != linked.BOOT.read_text()
    assert wait_status(client, before["id"], "rolled-back")["reason"] == "expired"
    assert not x.ACTIVE.exists() and not (JOURNAL / "scratch").exists()
    assert digest(base) == before["digest"]
    MARK.unlink()
    print("PASS boot compensation, authenticated terminal state and export")


def timeout(client, base, reboot):
    target = changed(base, False)
    pending = apply(client, target, preview(client, target))
    key = pending["id"]
    probe(x.BASE)
    if reboot:
        marker(key, base)
        print("PASS pending mixed reboot")
        return
    deadline = datetime.fromisoformat(pending["deadline"]).timestamp()

    def late(send):
        state = readback(send, key)
        # Keep the fresh LAN session. The deadline must not depend on
        # the previous request, a tab, this process or the panel clock.
        while time.time() < deadline + 0.1:
            time.sleep(0.25)
        final = wait_status(client, key, "rolled-back")
        assert final["reason"] == "expired"
        payload = form(id=key, proof=state["proof"], client_verified=True)
        assert send("POST", PREFIX + "confirm", payload, (409,))["stage"] == "rolled-back"
        print("PASS actual timeout and late confirmation rejected, seconds after deadline",
              round(time.time()-deadline, 2))

    lan_session(x.BASE + ".1", late)
    assert exported(client) == base
    probe(x.BASE)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("version")
    parser.add_argument("mode", choices=("preflight", "cycle", "cancel", "faults", "reservation", "timeout", "reboot", "after-boot"))
    args = parser.parse_args()
    assert (x.CURRENT / "VERSION").read_text().strip() == args.version
    client = x.session(x.PRIVATE)
    try:
        x.ORIGINAL_ACCESS = x.mixed_groups()
        probe(x.BASE)
        base = exported(client)
        if args.mode == "preflight":
            preflight(client, base)
        elif args.mode == "cycle":
            cycle(client, base)
        elif args.mode == "cancel":
            cancel(client, base)
        elif args.mode == "faults":
            faults(client, base)
        elif args.mode == "reservation":
            reservation(client, base)
        elif args.mode == "after-boot":
            reboot_result(client, base)
        else:
            timeout(client, base, args.mode == "reboot")
    finally:
        logout(client)


if __name__ == "__main__":
    main()
