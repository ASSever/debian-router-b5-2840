#!/usr/bin/env python3
"""Read-only contract test, using synthetic files and no HTTP credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "backend/internal/portable/testdata"


def evidence(paths):
    result = {}
    for path in paths:
        st = path.lstat()
        result[path] = (st.st_uid, st.st_gid, st.st_mode, st.st_size, st.st_ino,
                        st.st_mtime_ns, st.st_ctime_ns, hashlib.sha256(path.read_bytes()).digest())
    return result


def verify(binary, state):
    fixtures = sorted(FIXTURES.glob("*.json"))
    reference = ROOT / "docs/portable-fields.md"
    paired = FIXTURES / "paired-v1.yaml"
    paths = [*fixtures, reference, paired]
    before = evidence(paths)
    original = sorted(state.iterdir())

    def run(action, raw=b"", error=b""):
        proc = subprocess.run(
            [binary, "config-document", action], input=raw,
            env={"STATE_DIRECTORY": str(state), "ROUTER_AGENT_SOCKET": str(state / "absent.sock")},
            cwd=state, capture_output=True, timeout=10,
        )
        if error:
            assert proc.returncode != 0 and not proc.stdout and error in proc.stderr
            assert b"private-marker" not in proc.stderr
            return
        assert proc.returncode == 0 and not proc.stderr
        return proc.stdout

    assert run("reference") == reference.read_bytes().replace(b"\r\n", b"\n")
    for path in fixtures:
        if path.name.startswith("desired-"):
            continue
        data = path.read_bytes().replace(b"\r\n", b"\n")
        assert run("check", run("check", data)) == data
    yaml = paired.read_bytes().replace(b"\r\n", b"\n")
    canonical = paired.with_suffix(".json").read_bytes().replace(b"\r\n", b"\n")
    assert run("to-yaml", canonical) == yaml
    assert run("from-yaml", b"# comment\n" + yaml) == canonical
    run("from-yaml", yaml + b"---\nprivate-marker: 1\n", b"extra_document")
    run("from-yaml", b"schema: 1\nschema: private-marker\n", b"duplicate_key")
    run("from-yaml", b"schema: !private-marker 1\n", b"yaml_extension")
    legacy = (FIXTURES / "desired-v1.json").read_bytes()
    projection = json.loads(run("from-desired", legacy))
    assert not projection["unmapped"]
    expected = json.loads((FIXTURES / "portable-v1.json").read_bytes())
    assert projection["document"] == expected
    rules = json.loads((FIXTURES / "collections-v1.json").read_bytes())["sections"]["rules"]
    rules["items"][0]["id"] = rules["items"][1]["id"]
    for change, error in [
        ({"format": "private-marker"}, b"foreign_format"),
        ({"schema": 9}, b"unsupported_schema"),
        ({"sections": {"rules": rules}}, b"duplicate_id"),
        ({"sections": {"devices": {"items": [], "mode": "merge", "delete": ["old"]}}},
         b"explicit_intent_required"),
        ({"sections": {"wan": None}}, b"null_not_allowed"),
        ({"sections": {"private-marker": []}}, b"unknown_field"),
    ]:
        run("check", json.dumps(expected | change).encode(), error)
    run("apply", legacy, b"usage")
    assert evidence(paths) == before and sorted(state.iterdir()) == original
    print("PASS reference, conversion, four JSON examples, YAML pair, ten refusals, unchanged sources and state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--full-vm", action="store_true", help="use a pre-filled private tmpfs in KVM")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if args.full_vm:
        assert subprocess.check_output(["systemd-detect-virt"], text=True).strip() == "kvm"
        state = Path("/run/portable-lab")
        assert os.statvfs(state).f_bavail == 0 and state.is_mount()
        verify(binary, state)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            verify(binary, Path(tmp))


if __name__ == "__main__":
    main()
