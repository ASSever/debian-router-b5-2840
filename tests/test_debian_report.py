"""Only synthetic local APT data. No repository or root access required."""
import runpy
import sys
import unittest
from types import SimpleNamespace as Record
from unittest.mock import patch


class DebianReport(unittest.TestCase):
    def setUp(self):
        module = Record(version_compare=lambda a, b: int(a) - int(b))
        with patch.dict(sys.modules, apt_pkg=module):
            self.count = runpy.run_path("backend/internal/privilegedagent/debian_report.py")["local_counts"]
        self.index = Record(label="Debian-Security", codename="trixie-security", id=7,
                            filename=__file__, index_type="Debian Package Index")
        self.sources = Record(find_index=lambda index: Record(is_trusted=True))
        self.policy = Record(get_candidate_ver=lambda pkg: pkg.version_list[0])

    def test_available_and_installed_do_not_overlap(self):
        older = Record(ver_str="1", file_list=[(self.index, 0)])
        newer = Record(ver_str="2", file_list=[(self.index, 1)])
        cache = Record(file_list=[self.index], packages=[
            Record(current_ver=v, version_list=[newer, older]) for v in [None, older, newer]
        ])
        result = self.count(cache, self.sources, self.policy, "trixie")
        self.assertEqual((result["updates"], result["available"], result["installed"]), (1, 1, 1))

    def test_missing_untrusted_and_other_suite_are_unknown(self):
        cache = Record(file_list=[], packages=[])
        self.assertEqual(self.count(cache, self.sources, self.policy, "trixie"), {})
        cache.file_list.append(self.index)
        self.assertEqual(self.count(cache, self.sources, self.policy, "bookworm"), {"updates": 0})
        self.sources.find_index = lambda index: Record(is_trusted=False)
        self.assertEqual(self.count(cache, self.sources, self.policy, "trixie"), {})
