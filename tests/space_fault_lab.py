"""ENOSPC at the upgrade checkpoint on a private 64 MiB disposable filesystem."""
import errno
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time

from fault_lab import integrity, rto, smoke
from regression_lab import guard
from soak_lab import VERSION, command

ROOT = Path("/var/lib/debian-router-upgrade")
LOCK = "/run/lock/debian-router-install.lock"


def exercise():
    guard()
    assert not (ROOT / "pending").exists()
    version = VERSION.read_bytes()
    smoke()
    with tempfile.TemporaryDirectory(dir="/root") as folder:
        disk = Path(folder) / "volume"
        worker = Path(folder) / "worker.py"
        shutil.copyfile(ROOT / "worker.py", worker)
        with disk.open("xb") as output:
            output.truncate(64 * 1024**2)
        command("mkfs.ext4", "-q", "-m", "0", str(disk))
        os.unshare(os.CLONE_NEWNS)
        command("mount", "--make-rprivate", "/")
        command("mount", "-o", "loop,nodev,nosuid,noexec", str(disk), str(ROOT))
        try:
            assert command("findmnt", "-n", "-o", "SOURCE", "--mountpoint", str(ROOT)).startswith("/dev/loop")
            os.chmod(ROOT, 0o700)
            with (ROOT / "fill").open("xb", buffering=0) as output:
                try:
                    for _ in range(65):
                        output.write(bytes(1024**2))
                        os.fsync(output.fileno())
                except OSError as exc:
                    assert exc.errno == errno.ENOSPC
                else:
                    raise RuntimeError("expected ENOSPC")
            result = sp.run(["sh", "-ec", 'exec 9<>"$1"; exec python3 "$2" begin "$3"',
                             "check", LOCK, str(worker), str(VERSION.resolve().parent)],
                            timeout=10, capture_output=True)
            assert result.returncode == 7 and b"Upgrade failed:" in result.stderr
            assert not (ROOT / "pending").exists() and VERSION.read_bytes() == version
            smoke()
        finally:
            start = time.monotonic()
            command("umount", str(ROOT))
        assert not (ROOT / "pending").exists()
        integrity()
        smoke()
        rto("ENOSPC refused before API stop, post-cleanup", start, 60)


if __name__ == "__main__":
    exercise()
