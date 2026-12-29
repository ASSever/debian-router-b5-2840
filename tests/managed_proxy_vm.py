"""Boot and service proof. Only on the disposable Debian 13 release VM."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

from dual_lab import CLIENT6, TARGETS6, VIA6
import managed_proxy_lab as lab
import paths_lab
import transparent_lab as t
from tun_lab import BOX, ns, run

UNIT = "debian-router-managed-proxy.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
ROOT = lab.ROOT / "proxy-routing"
ACTIVE = ROOT / "active"
TEST = ROOT / "generation-197"
LIVE = "debian-router-sing-box.service"
SYNTHETIC = Path("/root/managed-197")


def switch(name):
    link = ROOT / "switch-197"
    link.symlink_to(name)
    link.replace(ACTIVE)
    run("systemctl", "restart", LIVE)


def prepare(policy):
    assert not UNIT_FILE.exists() and not UNIT_FILE.is_symlink()
    assert os.readlink(ACTIVE) == "initial" and not lab.command("status")["confirmed"]
    SYNTHETIC.mkdir()
    (SYNTHETIC/"boot").write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
    (SYNTHETIC/"initial").write_bytes((ACTIVE/"config.json").read_bytes())
    TEST.mkdir()
    (TEST/"config.json").write_text(json.dumps(lab.synthetic(SYNTHETIC, [t.VIA, VIA6])))
    switch(TEST.name)
    UNIT_FILE.write_text(run(*lab.CLI, "unit") + "\n")
    run("systemd-analyze", "verify", UNIT_FILE)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", UNIT)
    assert run("systemctl", "show", "-P", "FragmentPath", UNIT) == str(UNIT_FILE)
    assert run("systemctl", "show", "-P", "CapabilityBoundingSet", UNIT) == "cap_net_admin"
    assert run("systemctl", "show", "-P", "ProtectSystem", UNIT) == "strict"
    assert run("systemctl", "show", "-P", "Type", UNIT) == "notify"
    assert run("systemctl", "show", "-P", "MemoryMax", UNIT) == str(256 << 20)
    proposal = dict(policy=policy)
    rev = lab.command("preview", data=proposal)["revision"]
    lab.command("confirm", rev, data=proposal)
    (SYNTHETIC/"rev").write_text(rev)
    run("systemctl", "start", UNIT)


def cleanup():
    assert os.readlink(ACTIVE) == TEST.name
    assert UNIT_FILE.read_text().strip() == run(*lab.CLI, "unit")
    run("systemctl", "disable", "--now", UNIT)
    status = lab.command("status")
    assert status["shield"] and not status["ready"]
    # Only the disposable LAN, after both families have been checked.
    lab.command("release", (SYNTHETIC/"rev").read_text(), "confirm-isolated")
    assert not lab.command("status")["confirmed"]
    assert "b5_proxy_lock" not in run("nft", "list", "tables")
    assert "b5_transparent" not in run("nft", "list", "tables")
    assert not Path("/sys/class/net/b5tun").exists()
    for af in ["-4", "-6"]:
        assert "24170" not in run("ip", af, "rule") and "b5tun" not in run("ip", af, "rule")
    assert run("systemctl", "is-active", LIVE) == "active"
    switch("initial")
    assert (ACTIVE/"config.json").read_bytes() == (SYNTHETIC/"initial").read_bytes()
    UNIT_FILE.unlink()
    run("systemctl", "daemon-reload")
    (TEST/"config.json").unlink()
    TEST.rmdir()
    for file in ("server", "boot", "initial", "cert", "key", "rev"):
        (SYNTHETIC/file).unlink()
    SYNTHETIC.rmdir()
    print("PASS removed owned service, grant and fixture, explicit profile restored")


def check(other, rev):
    status = lab.command("status")
    assert status["ready"] and status["shield"] and status["revision"] == rev
    assert status["delivery"] == "unknown"
    for src, dst, via in [(t.CLIENT, t.TARGETS[0], t.VIA), (CLIENT6, TARGETS6[0], VIA6)]:
        for proto in ["tcp", "udp"]:
            assert t.packet(src, dst, proto, 9012) == via
            ctrl = "2001:db8:64:1::101" if ":" in src else t.CONTROL
            actual = ns(other, sys.executable, t.LAB, "probe", dst, proto, "9012", ctrl)
            assert actual == (ctrl if ":" in ctrl else t.DIRECT), (dst, proto, actual)
        assert lab.explicit(dst) == lab.socks(dst) == via
    print("PASS managed generation, explicit HTTP/SOCKS, selected/control TCP+UDP v4+v6")


def main(action):
    assert __debug__ and os.geteuid() == 0 and socket.gethostname() == "b5-step96"
    assert run("systemd-detect-virt") == "kvm"
    os.umask(0o077)
    if action == "cleanup":
        return cleanup()
    assert action in ("quick", "prepare", "boot")
    if action == "boot":
        assert (SYNTHETIC/"boot").read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
        assert lab.command("status")["shield"]
        assert run("systemctl", "is-enabled", UNIT) == "enabled"
        print("PASS independent shield on new boot")
    with ExitStack() as stack:
        other, policy = paths_lab.setup(stack)
        ns(other, "ip", "addr", "add", "2001:db8:64:1::101/64", "dev", "control", "nodad")
        ns(other, "ip", "-6", "route", "add", "2001:db8:99::/64", "via", "2001:db8:64:1::1")
        policy.pop("paths")
        policy["seconds"] = 0
        if action != "boot":
            prepare(policy)
        server = lab.process(stack, BOX, "run", "-c", SYNTHETIC/"server")
        time.sleep(1)
        assert server.poll() is None
        for _ in range(75):
            if lab.command("status")["ready"]:
                break
            time.sleep(.5)
        rev = (SYNTHETIC/"rev").read_text()
        pid = run("systemctl", "show", "-P", "MainPID", LIVE)
        assert int(pid) > 1
        check(other, rev)
        run("systemctl", "restart", UNIT)
        check(other, rev)
        assert run("systemctl", "show", "-P", "MainPID", LIVE) == pid
        if action != "prepare":
            cleanup()


if __name__ == "__main__":
    main(sys.argv[1])
