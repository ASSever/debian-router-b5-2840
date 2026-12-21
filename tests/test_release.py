"""Static trust anchors and offline installer policy, without a network or root."""
import hashlib
from pathlib import Path
import re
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
        roots = Path("scripts/sigstore-public.jsonl").read_bytes()
        self.assertIn(hashlib.sha256(roots).hexdigest().encode(), installer)
        for workflow in Path(".github/workflows").glob("*.yml"):
            for action in re.findall(r"uses: (\S+)", workflow.read_text()):
                self.assertRegex(action, r"^actions/[\w-]+@[0-9a-f]{40}$")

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
