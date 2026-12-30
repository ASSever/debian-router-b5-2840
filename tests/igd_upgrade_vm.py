#!/usr/bin/env python3
"""Interrupt the real offline installer after its switch, in disposable KVM only."""
import os
from pathlib import Path
import signal
import socket
import subprocess as sp
import sys
import time

ROOT = Path("/opt/debian-router-b5-2840")
PENDING = Path("/var/lib/debian-router-upgrade/pending")


def main():
    if os.geteuid() or socket.gethostname().split(".")[0] != "b5-step96" or \
            sp.check_output(["systemd-detect-virt", "--vm"]).strip() != b"kvm":
        raise RuntimeError("disposable KVM only")
    version = sys.argv[1]
    source = (Path.cwd() / "dist" / version).resolve(strict=True)
    old = (ROOT / "current").resolve(strict=True)
    agent = ROOT / "agent-current"
    if (source.parent != Path.cwd() / "dist" or version == old.name or PENDING.exists()
            or agent.resolve(strict=True) != old):
        raise RuntimeError("wrong baseline")
    interrupted = False
    start = time.monotonic()
    with sp.Popen(["/bin/sh", str(source / "install.sh"), "--offline", str(source),
                   "--install-version", version], stdin=sp.DEVNULL, stdout=sp.DEVNULL,
                  stderr=sp.DEVNULL, umask=0o022) as p:
        while p.poll() is None and time.monotonic() - start < 150:
            if PENDING.is_dir() and agent.resolve() != old:
                interrupted = True
                sent = time.monotonic()
                p.send_signal(signal.SIGTERM)
                break
            time.sleep(.005)
        code = p.wait(timeout=180)
    if not interrupted or code != 7 or PENDING.exists() or \
            any((ROOT / link).resolve(strict=True) != old for link in ("agent-current", "current")):
        raise RuntimeError("interruption guard", interrupted, code)
    print("PASS real installation interrupted after link switch, original restored s",
          round(time.monotonic() - sent, 3))


if __name__ == "__main__":
    main()
