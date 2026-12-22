from datetime import datetime, timedelta, timezone
import unittest

from soak_lab import validate


class SoakEvidence(unittest.TestCase):
    def setUp(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.rows = [
            dict(sequence=i, elapsed=i * 60, trial=False, version="fixture",
                 utc=(start + timedelta(minutes=i)).isoformat(), bytes_per_family=256000,
                 history={k: [i * 60000, 0] for k in ("metrics", "monitor")})
            for i in range(1441)
        ]

    def test_complete(self):
        validate(self.rows)

    def test_short(self):
        with self.assertRaises(RuntimeError):
            validate(self.rows[:-1])

    def test_invalid_sample(self):
        for key, value in (("trial", True), ("version", "other"), ("elapsed", 301),
                           ("sequence", 0), ("bytes_per_family", 0), ("utc", self.rows[-1]["utc"])):
            with self.subTest(key=key):
                rows = self.rows.copy()
                rows[3] = dict(rows[3], **{key: value})
                with self.assertRaises(RuntimeError):
                    validate(rows)

    def test_history_gap(self):
        self.rows[100]["history"]["metrics"][0] += 90000
        with self.assertRaises(RuntimeError):
            validate(self.rows)
