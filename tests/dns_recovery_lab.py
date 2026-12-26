"""Verify LAN DNS retries in the project's disposable two-link KVM only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

from dns_series import measure, series
from resolver_lab import API, LAN, WAN, PRIMARY, SECONDARY, guard, save, serve

SERVER = "192.0.2.1"
SERVICE = "debian-router-lan-dnsmasq.service"
RESOLV = Path("/etc/resolv.conf")
TRANSIENT = [f"first.{n}" for n in range(8)]


def upstream(address, log):
    seen = set()

    def drop(name, tcp):
        if not name.endswith((".series.test.", ".recovery.test.")):
            return True
        if tcp or address != PRIMARY:
            return False
        if name.startswith("first.") and name not in seen:
            seen.add(name)
            return True
        if name.startswith("slow."):
            time.sleep(.15)
        return name.startswith("silent.")

    serve(address, log, drop=drop)


@contextmanager
def isolated_dns():
    # Override only the service's view of the stub. A system-wide change
    # would also redirect background clients and persist in systemd-resolved.
    stub = Path("/run/systemd/resolve/stub-resolv.conf")
    if not RESOLV.is_symlink() or RESOLV.resolve() != stub:
        raise RuntimeError("Requires the original KVM system resolver link")
    original = RESOLV.read_bytes()
    dropins = Path("/run/systemd/system") / (SERVICE + ".d")
    override = dropins / "dns-test.conf"

    def restart():
        sp.check_call(["systemctl", "daemon-reload"])
        sp.check_call(["systemctl", "restart", SERVICE])
        pid = int(sp.check_output(["systemctl", "show", "-P", "MainPID", SERVICE]))
        assert pid > 1 and RESOLV.read_bytes() == original
        return Path(f"/proc/{pid}/root/etc/resolv.conf").read_bytes()

    with tempfile.TemporaryDirectory(dir="/run") as folder:
        candidate = Path(folder) / "fixture"
        candidate.write_text(f"nameserver {PRIMARY}\n")
        candidate.chmod(0o644)
        dropins.mkdir()
        try:
            override.write_text(f"[Service]\nBindReadOnlyPaths={candidate}:{stub}\n")
            loaded = restart()
            assert loaded == candidate.read_bytes()
            yield
        finally:
            override.unlink(missing_ok=True)
            dropins.rmdir()
            loaded = restart()
            assert loaded == original


def client(case):
    sp.run([*LAN, sys.executable, "-B", __file__, case], check=True, timeout=60)


def expect(label, status, *, tcp=False, expected="192.0.2.53"):
    result, elapsed = measure(SERVER, label + ".recovery.test.", tcp, expected, timeout=4)
    print(label, "tcp" if tcp else "udp", result, round(elapsed, 2), flush=True)
    assert result == status, (label, result, status)


def exercise(case):
    if case == "healthy":
        series(SERVER)
        series(SERVER, upstream=True)
        expect("slow", "ok")
    elif case in ("baseline", "retry"):
        # Vary the start within a second to expose the coarse retry cutoff.
        with ThreadPoolExecutor(max_workers=len(TRANSIENT)) as pool:
            tasks = []
            for label in TRANSIENT:
                tasks.append(pool.submit(expect, label, "timeout" if case == "baseline" else "ok"))
                time.sleep(.125)
            for task in tasks:
                task.result()
        expect("silent", "timeout")
        expect("silent", "ok", tcp=True)
        expect("recovered", "ok")
    elif case == "backup":
        expect("silent.backup", "ok", expected="192.0.2.54")
        expect("restored", "ok")
    elif case == "closed":
        expect("silent.closed", "SERVFAIL")
        expect("restored.closed", "ok")
    elif case == "local":
        series(SERVER)
    else:
        raise ValueError(case)


def count(log, label, mode="udp"):
    return log.read_text().splitlines().count(f"{mode} {label}.recovery.test.")


def check(request, baseline):
    guard()
    original = request(API)["config"]
    assert not original["primary"] and not original.get("resolver")
    system_dns = RESOLV.read_bytes()
    lan_config = Path("/var/lib/debian-router-agent/lan-dnsmasq.conf")
    previous = lan_config.read_bytes()
    assert b"no-resolv" not in previous
    assert "default" not in sp.check_output(["ip", "route"], text=True)
    with tempfile.TemporaryDirectory() as folder, ExitStack() as cleanup:
        first, second = [Path(folder) / name for name in ("first", "second")]
        route = ["ip", "-6", "route"]
        args = [SECONDARY + "/128", "dev", "enp1s0"]
        sp.check_call([*route, "add", *args])
        cleanup.callback(sp.check_call, [*route, "del", *args])
        for address, log in ((PRIMARY, first), (SECONDARY, second)):
            args = [address + ("/24" if address == PRIMARY else "/64"), "dev", "peer"]
            sp.check_call([*WAN, "ip", "addr", "add", *args] + ([] if address == PRIMARY else ["nodad"]))
            cleanup.callback(sp.check_call, [*WAN, "ip", "addr", "del", *args])
            proc = sp.Popen([*WAN, sys.executable, "-B", __file__, address, str(log)])
            cleanup.callback(proc.wait, timeout=5)
            cleanup.callback(proc.terminate)
            for _ in range(50):
                if log.exists():
                    break
                time.sleep(.1)
            assert proc.poll() is None and log.exists()
        with isolated_dns():
            client("healthy")
            # Discard independent system lookups, but count any leaked local question.
            lines = [line for line in first.read_text().splitlines()
                     if line.endswith((".series.test.", ".recovery.test.", "router.home.arpa."))]
            assert len(lines) == len(set(lines)) == 601
            assert all(".series.test." in line or "slow.recovery.test." in line for line in lines)
            assert not second.read_bytes()
            client("baseline" if baseline else "retry")
            sent = ([count(first, label) for label in TRANSIENT],
                    count(first, "silent"), count(first, "silent", "tcp"))
            print("System DNS attempts transient, persistent, TCP", sent, flush=True)
            attempts = 1 if baseline else 2
            assert sent == ([attempts] * len(TRANSIENT), attempts, 1)
            assert not second.read_bytes()
        try:
            save(request, dict(original, primary=PRIMARY, backup=SECONDARY,
                               resolver=dict(transport="udp", fallback="secondary")))
            client("backup")
            assert count(first, "silent.backup") == count(second, "silent.backup") == 1
            assert count(first, "restored") == 1 and not count(second, "restored")
            save(request, dict(original, primary=PRIMARY, backup="",
                               resolver=dict(transport="udp", fallback="closed")))
            client("closed")
            assert 1 <= count(first, "silent.closed") <= 2
            assert count(first, "restored.closed") == 1
            assert second.read_text().splitlines() == ["udp silent.backup.recovery.test."]
            assert count(first, "silent") == sent[1]
        finally:
            if request(API)["config"] != original:
                save(request, original)
    assert request(API)["config"] == original
    assert lan_config.read_bytes() == previous and RESOLV.read_bytes() == system_dns
    assert RESOLV.is_symlink()
    client("local")
    print("PASS DNS policy, system resolver, LAN file and local series restored")


if __name__ == "__main__":
    guard()
    if len(sys.argv) == 3:
        upstream(sys.argv[1], Path(sys.argv[2]))
    else:
        exercise(sys.argv[1])
