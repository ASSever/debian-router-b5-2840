"""Exercise the embedded worker protocol using a temporary local state directory."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def module():
    spec = importlib.util.spec_from_file_location("update", "backend/internal/privilegedagent/web_update.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    return worker


class WebUpdateTests(unittest.TestCase):
    def setUp(self):
        self.u = module()
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.u.BASE = root = Path(work.name)
        self.u.PENDING = root / "pending"
        self.u.STATE = root / "state"
        self.u.CACHE = root / "cache"
        self.u.PREFIX = root
        self.old = "0.1.0-step138-20261221-1707-r151"
        self.new = "0.1.0-step139-20261221-1710-r152"
        for name in ("current", "agent-current"):
            (root / name).mkdir()
            (root / name / "VERSION").write_text(self.old)

    def test_strict_order_and_no_external_target(self):
        u = self.u
        self.assertTrue(u.newer(self.old, self.new))
        for candidate in (self.old, self.new + "/..", self.new.replace("139", "137"), self.new + "\n"):
            self.assertFalse(u.newer(self.old, candidate))
        with self.assertRaises(ValueError):
            u.enqueue("url", "0" * 32)
        self.assertEqual(u.enqueue("install", "0" * 32)["error"], "update_conflict")
        self.assertFalse(u.STATE.exists())

    def test_stable_channel_and_candidate_order(self):
        for base in (self.old, "1.0.0-rc.1", "1.0.0-rc.10"):
            self.assertTrue(self.u.newer(base, "1.0.0"))
            for rejected in ("1.0.0-rc.2", "1.0.0-rc.0", "1.00.0", "1.0.0\n"):
                self.assertFalse(self.u.newer(base, rejected))
        self.assertFalse(self.u.newer("1.0.0", self.new))
        self.assertFalse(self.u.newer("1.0.1", "1.0.0"))
        self.assertTrue(self.u.newer("1.0.2", "1.0.10"))
        for base in ("1.0.0", "1.1.0-rc.1", "1.1.0-rc.9", "1.1.0-rc.10"):
            self.assertFalse(self.u.newer(base, "1.1.0-rc.10"))
            self.assertTrue(self.u.newer(base, "1.1.0"))
        self.assertFalse(self.u.newer("1.1.0-rc.1", "1.0.0"))

    @patch("shutil.disk_usage")
    def test_latest_never_downloads_a_candidate(self, usage):
        usage.return_value.free = 2 * 1024**3
        for prerelease in (True, False):
            manifest = self.u.BASE / "release.json"
            manifest.write_text(self.u.json.dumps(dict(tag_name="v1.0.0-rc.1",
                                                       prerelease=prerelease, draft=False)))
            with patch.object(self.u, "download", return_value=manifest) as fetch:
                with self.assertRaises(ValueError):
                    self.u.check(dict(base=self.old))
                fetch.assert_called_once()

    def test_submission_deduplicates_before_launch(self):
        u = self.u
        with patch.object(u, "run") as launch:
            pending = u.enqueue("check", "0" * 32)
            with patch.object(u, "load", return_value=pending):
                for key in ("0" * 32, pending["revision"]):
                    self.assertEqual(u.enqueue("check", key)["error"], "update_conflict")
            launch.assert_called_once()

    def test_unverified_assets_never_invoke_installer(self):
        u = self.u
        state = dict(phase="activating", revision="1"*32, base=self.old, available=self.new, sha256="0"*64)
        with patch.object(u, "load", return_value=state), patch.object(u, "run") as execute:
            u.worker(state["revision"])
            execute.assert_not_called()
        self.assertEqual(state["phase"], "failed")

    def test_busy_or_expired_candidate(self):
        u = self.u
        state = dict(phase="ready", base=self.old, available=self.new, changed=0, revision="a"*32)
        with patch.object(u, "load", return_value=state):
            self.assertEqual(u.view()["phase"], "expired")
            u.PENDING.touch()
            self.assertEqual(u.enqueue("check", state["revision"])["error"], "update_conflict")
