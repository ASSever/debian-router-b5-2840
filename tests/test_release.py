"""Static trust anchors and offline installer policy, without a network or root."""
import hashlib
import io
import tarfile
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


class ReleaseTests(unittest.TestCase):
    def test_pins(self):
        installer = Path("install.sh").read_bytes()
        digest = hashlib.sha256(installer).hexdigest()
        self.assertEqual(Path("README.md").read_text().count(digest), 2)
        self.assertIn(b'--bundle "$stage/$archive.bundle.json"', installer)
        workflow = Path(".github/workflows/release.yml").read_text()
        self.assertIn('--bundle "$archive.bundle.json"', workflow)
        worker = Path("scripts/upgrade_guard.py").read_bytes()
        self.assertIn(hashlib.sha256(worker).hexdigest().encode(), installer)
        self.assertIn(b'for artifact in "$archive" install.sh upgrade_guard.py', installer)
        self.assertIn("upgrade_guard.py", workflow)
        roots = Path("scripts/sigstore-public.jsonl").read_bytes()
        self.assertIn(hashlib.sha256(roots).hexdigest().encode(), installer)
        for workflow in Path(".github/workflows").glob("*.yml"):
            for action in re.findall(r"uses: (\S+)", workflow.read_text()):
                self.assertRegex(action, r"^actions/[\w-]+@[0-9a-f]{40}$")

    def test_public_metadata_under_restrictive_umask(self):
        source = Path("install.sh").read_text()
        line = next(line for line in source.splitlines() if line.endswith(' "$release_tmp/VERSION"'))
        with tempfile.TemporaryDirectory() as work:
            Path(work, "pkg").mkdir()
            Path(work, "pkg", "VERSION").write_text("test-release\\n")
            script = 'umask 077; stage=$PWD; release_tmp=$PWD; package=pkg; ' + line
            subprocess.run(["sh", "-ec", script], cwd=work, check=True)
            self.assertEqual(Path(work, "VERSION").stat().st_mode & 0o777, 0o644)

    def test_redirected_download(self):
        # A tiny metadata limit must not terminate the transport when stdout
        # points to an existing installer log larger than that limit.
        source = Path("install.sh").read_text()
        start = source.index("fetch_asset()")
        fetch = source[start:source.index("verify_origin()", start)]
        with tempfile.TemporaryDirectory() as work:
            helper = Path(work, "helper")
            helper.write_text('#!/bin/sh\necho message\necho log >&2\necho ok > "$3"\n')
            helper.chmod(0o700)
            log = Path(work, "installer.log")
            log.write_bytes(b"x" * 8192)
            script = fetch.replace("/usr/lib/apt/apt-helper", str(helper))
            script += 'stage=$PWD; offline=; fetch_asset metadata url 2 >>installer.log 2>&1\n'
            subprocess.run(["sh", "-ec", script], cwd=work, check=True)
            self.assertEqual((Path(work) / "metadata").read_text(), "ok\n")
            self.assertEqual(log.stat().st_size, 8192)

    def test_candidate_workflow(self):
        source = Path(".github/workflows/release.yml").read_text()
        self.assertIn('--prerelease --latest=false', source)
        self.assertIn('test "$REVIEWED" = "$GITHUB_SHA"', source)
        self.assertIn("release/sbom.tsv", source)
        self.assertIn("release/notes.md", source)
        self.assertIn('if [ "$VERSION" = 1.0.0 ]; then flags=(--latest); fi', source)
        self.assertIn('[[ "$ACCEPTED" =~ ^[0-9a-f]{64}$ ]]', source)
        self.assertIn('scripts/compare_release.py', source)
        self.assertIn('git/ref/tags/v$previous', source)

    def test_package_comparison(self):
        from scripts.compare_release import compare

        def build(version, data=b"site", mode=0o644, extra=None):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                files = [("VERSION", (version + "\n").encode()), ("web/index.html", data)]
                if extra:
                    files.append((extra, b""))
                for name, body in files:
                    entry = tarfile.TarInfo(f"debian-router-b5-2840-{version}/{name}")
                    entry.size, entry.mode = len(body), mode
                    archive.addfile(entry, io.BytesIO(body))
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as work:
            old, new = Path(work, "rc"), Path(work, "stable")
            old.write_bytes(build("1.0.0-rc.2"))
            args = old, "1.0.0-rc.2", new, "1.0.0"
            new.write_bytes(build("1.0.0"))
            compare(*args)
            for change in (dict(data=b"other"), dict(mode=0o755), dict(extra="VERSION"),
                           dict(extra="../escape"), dict(extra="new")):
                new.write_bytes(build("1.0.0", **change))
                with self.assertRaises(ValueError):
                    compare(*args)

    def test_order(self):
        source = Path("install.sh").read_text()
        start = source.index("check_release_order()")
        policy = source[start:source.index("vendor_asset()", start)]
        policy = policy.replace("/opt/debian-router-b5-2840/current", '"$PWD"')
        with tempfile.TemporaryDirectory() as work:
            for current, candidate, expected in [
                ("136", "137", 0), ("137", "137", 0),
                ("138", "137", 5), ("136", "135", 5),
            ]:
                for run in (146, 147, 148):
                    Path(work, "VERSION").write_text(f"0.1.0-step{current}-20261221-1506-r{run}\n")
                    script = 'release_error() { exit 5; }\n' + policy + (
                        f'package_version=0.1.0-step{candidate}-20261221-1506-r147\n'
                        'check_release_order\n'
                    )
                    result = subprocess.run(["sh", "-ec", script], cwd=work, check=False)
                    denied = run > 147 or (run == 147 and current != candidate)
                    self.assertEqual(result.returncode, 5 if denied else expected)

    @unittest.skipUnless(shutil.which("dpkg"), "Debian version ordering")
    def test_release_candidates(self):
        source = Path("install.sh").read_text()
        policy = source[source.index("check_release_order()"):source.index("vendor_asset()")]
        policy = policy.replace("/opt/debian-router-b5-2840/current", '"$PWD"')
        with tempfile.TemporaryDirectory() as work:
            versions = ["0.1.0-step146-20261225-1846-r162", "1.0.0-rc.1",
                        "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0", "1.0.1", "1.0.10"]
            for i, current in enumerate(versions):
                Path(work, "VERSION").write_text(current + "\n")
                for j, candidate in enumerate(versions):
                    script = 'release_error() { exit 5; }\n' + policy + (
                        f'package_version={candidate}\ncheck_release_order\n')
                    result = subprocess.run(["sh", "-ec", script], cwd=work, check=False)
                    self.assertEqual(result.returncode, 5 if i > j else 0, (current, candidate))
