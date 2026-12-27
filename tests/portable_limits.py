#!/usr/bin/env python3
"""Measure a fresh Linux process per conversion on synthetic KVM data."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

FIXTURE = Path(__file__).resolve().parents[1] / "backend/internal/portable/testdata/paired-v1.json"
LIMIT = 2 << 20


def measure(binary, mode, raw):
    with tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
        inp.write(raw)
        inp.seek(0)
        start = time.monotonic()
        pid = os.fork()
        if not pid:
            try:
                os.dup2(inp.fileno(), 0)
                os.dup2(out.fileno(), 1)
                os.execv(binary, [str(binary), "config-document", mode])
            finally:
                os._exit(127)
        _, status, usage = os.wait4(pid, 0)
        if status:
            raise RuntimeError(mode, os.waitstatus_to_exitcode(status))
        elapsed = time.monotonic() - start
        out.seek(0)
        data = out.read()
        print(mode, len(raw), "->", len(data), "RSS KiB", usage.ru_maxrss,
              "seconds", round(elapsed, 3), flush=True)
        return data


def round_trip(binary, doc):
    raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
    canonical = measure(binary, "check", raw)
    yaml = measure(binary, "to-yaml", canonical)
    assert measure(binary, "from-yaml", yaml) == canonical
    return len(canonical)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    if subprocess.check_output(["systemd-detect-virt"], text=True).strip() != "kvm":
        raise RuntimeError("requires disposable KVM")
    doc = json.loads(FIXTURE.read_bytes())
    round_trip(binary, doc)
    sections = doc["sections"]
    original = sections["devices"]["items"][0]
    devices = [
        dict(original, id=f"device-{n:04d}", mac=f"02:00:00:00:{n//256:02x}:{n%256:02x}",
             name="x" * 64, comment="x" * 512)
        for n in range(2048)
    ]
    sections["devices"]["items"] = devices
    round_trip(binary, doc)
    for device in devices:
        device["comment"] = ""
    servers = sections["services"]["transport"]["servers"]
    servers.extend(dict(servers[0], id=i + 1) for i in range(4095))
    assert len(servers) == 4096
    remaining = LIMIT - round_trip(binary, doc)
    assert 0 <= remaining <= 1024 * len(devices)
    # A two-byte character allows exact byte padding within 512 characters.
    for device in devices:
        size = min(1024, remaining)
        device["comment"] = "я" * (size // 2) + "z" * (size % 2)
        remaining -= size
    assert round_trip(binary, doc) == LIMIT
    print("PASS maximum JSON byte budget with 2048 profiles and 4096 servers")


if __name__ == "__main__":
    main()
