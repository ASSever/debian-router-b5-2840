"""Exercise the actual scoped unit only in a disposable Debian 13 release VM."""
from contextlib import ExitStack
from pathlib import Path
import os
import shutil
import socket
import subprocess as sp
import sys

import zapret_path_lab as test
from tun_lab import run

UNIT = "debian-router-zapret-path.service"
LINKS = "b5-zapret-fixture.service"
SYSTEM = Path("/etc/systemd/system")
HERE = Path("/root/zapret-fixture")
BOOT = Path("/proc/sys/kernel/random/boot_id")
OLD = test.lab.ROOT / "current"


def system(*args):
    return run("systemctl", *args)


def prepare():
    assert not test.SAVED.exists() and not test.lab.ROOT.exists()
    assert not (SYSTEM/UNIT).exists() and not (SYSTEM/LINKS).exists()
    assert not test.WORK.exists() and not HERE.exists()
    assert system("show", "-P", "ActiveState", test.lab.UNIT) == "inactive"
    HERE.mkdir(mode=0o700)
    for name in ("zapret_path_vm", "zapret_path_lab", "zapret_lab", "tun_lab",
                 "path_sources_lab", "transparent_lab"):
        shutil.copyfile(Path(__file__).with_name(name+".py"), HERE/(name+".py"))
    (HERE/"boot").write_bytes(BOOT.read_bytes())
    (HERE/"exclude").write_text("^"+test.HOSTS[0]+"\n")
    run(test.CONFIG, "apply", "alt11", HERE/"exclude")
    (HERE/"original").write_text(os.readlink(OLD))
    (SYSTEM/LINKS).write_text(f"""[Unit]
Description=Isolated links for scoped profile acceptance
Before={UNIT}
ConditionVirtualization=kvm
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B {HERE}/zapret_path_vm.py links
RemainAfterExit=true
[Install]
WantedBy=multi-user.target
""")
    (SYSTEM/UNIT).write_text(run(*test.CLI, "unit")+"\n")
    run("systemd-analyze", "verify", SYSTEM/LINKS, SYSTEM/UNIT)
    system("daemon-reload")
    system("enable", LINKS, UNIT)
    system("start", LINKS)
    assert os.readlink(OLD) == (HERE/"original").read_text()
    rev = test.confirm("alt11")
    (HERE/"rev").write_text(rev)
    system("start", UNIT)


def observed():
    assert (SYSTEM/UNIT).read_text().strip() == run(*test.CLI, "unit")
    for option, value in (("Type","notify"),("ProtectSystem","strict"),
                          ("NetworkNamespacePath","/run/netns/"+test.SITE),
                          ("MemoryMax",str(128<<20)), ("ActiveState","active"),
                          ("CapabilityBoundingSet","cap_net_admin cap_net_raw")):
        actual = system("show", "-P", option, UNIT)
        assert actual == value, (option,actual)
    assert "debian-router-agent.service" in system("show", "-P", "After", UNIT).split()
    assert system("is-enabled", UNIT) == "enabled"
    state = test.cli("status")
    assert state["revision"] == (HERE/"rev").read_text()
    assert state["ready"] and state["owned"] and state["current"]


def cleanup():
    system("disable","--now",UNIT,LINKS)
    test.clean()
    test.cli("release", (HERE/"rev").read_text())
    assert not test.SAVED.exists()
    assert os.readlink(OLD) == (HERE/"original").read_text()
    assert run(test.CONFIG,"show") == "alt11\n^"+test.HOSTS[0]
    for name in (test.A,test.B,test.SITE,test.SERVER,test.SWITCH):
        assert not run("ip","netns","pids",name)
        run("ip","netns","del",name)
    assert system("show","-P","ActiveState",test.lab.UNIT) == "inactive"
    for name in (LINKS,UNIT):
        (SYSTEM/name).unlink()
    system("daemon-reload")
    # Keep only this guest's synthetic generation for independent inspection.
    test.lab.ROOT.rename(HERE/"retired")
    for name in ("cert","key","edge"):
        (test.WORK/name).unlink(missing_ok=True)
    test.WORK.rmdir()
    HERE.rename(Path("/root")/("zapret-retired-"+str(os.getpid())))
    print("PASS original active generation, exception and independent service restored")


def main(action):
    assert __debug__ and os.geteuid()==0 and socket.gethostname()=="b5-step96"
    assert run("systemd-detect-virt")=="kvm"
    os.umask(0o077)
    if action=="links":
        assert Path(__file__).parent == HERE
        return test.setup()
    if action in ("quick","prepare"):
        prepare()
    else:
        assert action=="boot" and (HERE/"boot").read_bytes()!=BOOT.read_bytes()
    observed()
    with ExitStack() as stack:
        test.servers(stack)
        test.matrix("alt11")
        system("restart",UNIT)
        observed()
        test.matrix("alt11")
        print("PASS genuine notify and service restart",action,flush=True)
        if action=="prepare":
            return
        system("kill","--kill-whom=main","--signal=KILL",UNIT)
        test.wait_for(lambda: system("show","-P","ActiveState",UNIT)=="failed")
        test.wait_for(lambda: not test.queue())
        assert not test.cli("status")["ready"]
        # The queue counts submissions before the kernel rejects them.
        # Prove denial immediately and check the counter again after expiry.
        test.probe(test.A, "1", False)
        test.probe(test.B, "1")
        test.wait_for(lambda: "elements" not in test.site(
            "nft", "list", "set", "inet", "b5_zap_path", "live"))
        test.matrix("lost")
        assert "b5_zap_path" in test.site("nft","list","tables")
        test.cli("release", (HERE/"rev").read_text())
        test.clean()
        system("reset-failed",UNIT)
        assert test.confirm("alt11") == (HERE/"rev").read_text()
        print("PASS supervisor lost, scoped block retained until explicit release")
        original=(HERE/"original").read_text()
        # A previously valid symlink changed during downtime.
        OLD.unlink()
        try:
            p=sp.run(["systemctl","start",UNIT],capture_output=True,timeout=40)
            assert p.returncode and not test.cli("status")["ready"]
            test.clean()
        finally:
            OLD.symlink_to(original)
            system("reset-failed",UNIT)
        system("start",UNIT)
        observed()
        system("stop",UNIT)
        test.matrix("off")
    cleanup()


if __name__=="__main__":
    main(sys.argv[1])
