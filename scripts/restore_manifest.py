"""Derive the private restore credential from a release verified offline."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile


def checked_package(kit, installer, version, digest):
    """The installer is independently trusted, not supplied by a backup."""
    package = kit / "router-api-linux-amd64.tar.gz"
    with package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("unexpected package")
        subprocess.run(["sh", str(installer), "--offline", str(kit), "--fetch-version", version],
                       stdout=sys.stderr, check=True, timeout=240)
        if not os.path.samestat(package.stat(), os.fstat(stream.fileno())):
            raise ValueError("package replaced")
        stream.seek(0)
        prefix = f"debian-router-b5-2840-{version}/"
        entries = {}
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for info in archive:
                if info.isdir():
                    continue
                name = info.name.removeprefix(prefix)
                if (not info.isfile() or name == info.name or name in entries or
                        any(part in {"", ".", ".."} for part in name.split("/"))):
                    raise ValueError("unexpected package member")
                with archive.extractfile(info) as member:
                    entries[name] = hashlib.file_digest(member, "sha256").hexdigest()
        stream.seek(0)
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("release changed")
    result = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    if len(entries) < 29 or len(result) > 4095:
        raise ValueError("unexpected package size")
    return result


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("usage: restore_manifest.py KIT TRUSTED_INSTALLER VERSION SHA256")
    print(checked_package(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), *sys.argv[3:]))
