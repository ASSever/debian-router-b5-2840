"""Executable regression barriers for the archive and both editable encodings."""
from copy import deepcopy
import json
import unittest

import portability_matrix as matrix
from settings_coverage import ROOT


class PortabilityTests(unittest.TestCase):
    def test_owner_and_adapter_loss(self):
        groups = matrix.contract()
        lines = matrix.baseline() | set(matrix.EXTENSIONS)
        for key, use in groups.items():
            with self.subTest(capability=key):
                adapter = "adapter " + key + " " + use
                fixture = json.dumps(sorted(lines - {adapter}))
                with self.assertRaises(ValueError) as error:
                    matrix.check_contract(lines, set(json.loads(fixture)), {}, {})
                self.assertEqual(str(error.exception), "lost capability: " + adapter)
                matrix.check_contract(lines, set(json.loads(fixture)) | {adapter}, {}, {})

    def test_extension_needs_two_field_cases(self):
        for kind in ("file", "owner"):
            field = kind + " example.field"
            both = {"TestPrevious": "example.field", "TestNext": "example.field"}
            for cases, tests in (((), both), (("TestNext",) * 2, both),
                                 (tuple(both), {}), (tuple(both), both | {"TestNext": "wrong"})):
                with self.assertRaises(ValueError):
                    matrix.check_contract(set(), {field}, {field: cases}, tests)
            matrix.check_contract(set(), {field}, {field: tuple(both)}, both)

    def test_valid_json_losing_a_service(self):
        folder = ROOT / "backend/internal/portable/testdata"
        original = json.loads((folder / "full-v1.json").read_bytes())
        for key in original["sections"]["services"]:
            with self.subTest(service=key):
                changed = deepcopy(original)
                saved = changed["sections"]["services"].pop(key)
                with self.assertRaises(ValueError) as error:
                    matrix.compare(original, json.loads(json.dumps(changed)))
                self.assertEqual(str(error.exception), "portable field IDs: sections.services." + key)
                changed["sections"]["services"][key] = saved
                matrix.compare(original, changed)

    def test_safe_report_and_order(self):
        a = {"sections": {"services": {"units": [{"id": "first"}, {"id": "second"}]}}}
        b = deepcopy(a)
        b["sections"]["services"]["units"].reverse()
        b["private-name"] = "private-value"
        with self.assertRaises(ValueError) as error:
            matrix.compare(a, b)
        self.assertEqual(str(error.exception), "portable field IDs: sections.services.units[].id, unknown-field")
        self.assertEqual(matrix.differences({"k": False}, {"k": 0}, {"k"}), ["k"])
