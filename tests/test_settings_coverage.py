"""The maintained catalog must make an explicit decision about every source."""

from copy import deepcopy
import json
import re
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import settings_coverage as coverage
import settings_probe as probe


class SettingsCoverageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = coverage.discover()

    def setUp(self):
        self.rows = coverage.load()

    def test_ownership_and_field_policy(self):
        owners = coverage.validate(self.rows, self.sources)
        self.assertEqual(owners["agent", "overview-sources"], "history")
        self.assertEqual(owners["cli", "wifi-ap"], "wifi")
        self.assertEqual(owners["cli", "igd-probe"], "diagnostics")
        self.assertEqual(owners["cli", "igd-lease"], "diagnostics")
        self.assertEqual(owners["writer", "network.igdSocket"], "diagnostics")
        self.assertEqual(owners["cli", "router-api transfer"], "restore")
        restore = next(row for row in self.rows if row["id"] == "restore")
        self.assertIn("candidate_checked", restore["types"]["router-api.readiness"])
        self.assertIn("obstacles", restore["types"]["router-api.readiness"])
        self.assertEqual(owners["writer", "router-api.transferStore.publish"], "restore")
        self.assertEqual(owners["writer", "managed.Save"], "agent.contract")
        self.assertEqual(owners["writer", "router-api.servicePart.move"], "restore")
        self.assertEqual(owners["agent", "configuration-file"], "restore")
        for action in ("apply", "confirm", "cancel"):
            self.assertEqual(owners["http", "POST /api/config/" + action], "restore")
        self.assertEqual(owners["writer", "devices.RestoreProfile"], "devices")
        self.assertEqual(owners["writer", "authsession.RestorePolicy"], "access")
        self.assertEqual(owners["file", "/var/lib/debian-router-agent/sqm-profile.json"], "sqm")
        self.assertEqual(owners["table", "device_profiles"], "devices")
        self.assertEqual(owners["unit", "ifup@<management>.service"], "roles")
        groups = {r["id"] for r in self.rows}
        for row in self.rows:
            with self.subTest(group=row["id"]):
                self.assertIn(row["dependency"], groups | {"Debian", "SQLite", "management guard"})
                self.assertTrue(row["excluded"])
                self.assertTrue(any(row.get(k) for k in coverage.RESOURCE_KINDS))
                for field in coverage.field_table(row):
                    self.assertEqual(field["owner"], row["owner"])
                    if field["portability"] in ("local", "excluded"):
                        self.assertFalse(field["editable"])
                    if coverage.SENSITIVE.search(field["id"].split(".")[-1]):
                        self.assertEqual(field["privacy"], "restricted")
                        self.assertFalse(field["editable"])

    def test_vpn_startup_is_machine_local(self):
        row = next(item for item in self.rows if item["id"] == "vpn")
        fields = [f for f in coverage.field_table(row) if ".startupPolicy." in f["id"]]
        self.assertEqual(len(fields), 7)
        for field in fields:
            self.assertFalse(field["editable"])
            self.assertEqual((field["portability"], field["privacy"]), ("local", "restricted"))

    def test_vpn_boot_policy_is_machine_local(self):
        row = next(item for item in self.rows if item["id"] == "vpn")
        fields = [f for f in coverage.field_table(row) if ".bootPolicy." in f["id"]]
        self.assertEqual(len(fields), 2)
        for field in fields:
            self.assertFalse(field["editable"])
            self.assertEqual((field["portability"], field["privacy"]), ("local", "restricted"))

    def test_vpn_receipt_excluded(self):
        row = next(item for item in self.rows if item["id"] == "vpn")
        fields = [f for f in coverage.field_table(row) if ".vpnReceipt." in f["id"]]
        self.assertEqual(len(fields), 6)
        for field in fields:
            self.assertEqual((field["editable"], field["portability"]), (False, "excluded"))

    def test_vpn_edits_are_not_portable_settings(self):
        row = next(item for item in self.rows if item["id"] == "vpn")
        fields = {item["id"]: item for item in coverage.field_table(row)}
        for name, mode in [("preshared_key", "protected"), ("psk_action", "excluded")]:
            item = fields["vpn.vpn.Request." + name]
            self.assertEqual(item["privacy"], "restricted")
            self.assertEqual(item["portability"], mode)
            self.assertFalse(item["editable"])

    def test_snapshot_adapters_cover_each_group_once(self):
        path = Path(__file__).resolve().parents[1] / "backend/cmd/router-api/snapshot_coverage.go"
        adapters = path.read_text("utf-8").split("var snapshotAdapters =", 1)[1].split("\n}", 1)[0]
        ids = re.findall(r'^\s*\{"([^"]+)",', adapters, re.MULTILINE)
        self.assertCountEqual(ids, [row["id"] for row in self.rows])

    def test_open_descriptor_group_change_is_a_writer(self):
        body = "func changeGroup() {\n file.Chown(-1, group)\n}"
        self.assertEqual(list(coverage.writers("lab", body)), ["lab.changeGroup"])

    def test_unknown_registrations_fail_closed(self):
        actual = deepcopy(self.sources)
        actual["http"].update(coverage.routes('mux.HandleFunc("PATCH /api/example", a.save)'))
        with self.assertRaisesRegex(ValueError, "unowned http.*PATCH /api/example"):
            coverage.validate(self.rows, actual)
        with self.assertRaisesRegex(ValueError, "unclassified HTTP"):
            list(coverage.routes("mux.HandleFunc(dynamic, a.write)"))
        actual = deepcopy(self.sources)
        actual["writer"].update(coverage.writers("lab", 'func newWriter() {\n os.WriteFile("x", b, 0600)\n}'))
        with self.assertRaisesRegex(ValueError, "unowned writer.*lab.newWriter"):
            coverage.validate(self.rows, actual)
        for kind in ("agent", "cli", "unit", "table", "file", "filenames"):
            with self.subTest(kind=kind):
                actual = deepcopy(self.sources)
                actual[kind].add("unregistered")
                with self.assertRaisesRegex(ValueError, "unregistered"):
                    coverage.validate(self.rows, actual)

    def test_duplicate_group_field_and_json_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate.*roles"):
            coverage.validate(self.rows + [self.rows[0]], self.sources)
        self.rows[0]["fields"].append("management")
        with self.assertRaisesRegex(ValueError, "duplicate field id: roles.management"):
            coverage.validate(self.rows, self.sources)
        with self.assertRaisesRegex(ValueError, "duplicate key: owner"):
            json.loads('{"owner":"a","owner":"b"}', object_pairs_hook=coverage.unique_pairs)

    def test_changed_contract_and_missing_decision(self):
        for kind, key in (("columns", "device_profiles"), ("types", "privilegedagent.Request")):
            actual = deepcopy(self.sources)
            actual[kind][key].append("unexpected")
            with self.assertRaisesRegex(ValueError, key):
                coverage.validate(self.rows, actual)
        actual = deepcopy(self.sources)
        route = next(iter(actual["http"]))
        actual["http"][route] = "unexpected"
        with self.assertRaisesRegex(ValueError, "handler drift"):
            coverage.validate(self.rows, actual)
        del self.rows[0]["owner"]
        with self.assertRaisesRegex(ValueError, "roles: missing owner"):
            coverage.validate(self.rows, self.sources)


class SettingsProbeTest(unittest.TestCase):
    def test_states_are_distinct(self):
        self.assertEqual(probe.classify(False, "unknown", False, False, "missing"), "absent")
        self.assertEqual(probe.classify(False, "unknown", False, False, "unavailable"), "unavailable")
        self.assertEqual(probe.classify(True, "disabled", False, True, "failed"), "unavailable")
        self.assertEqual(probe.classify(True, "disabled", False, False, "inactive"), "disabled")
        self.assertEqual(probe.classify(True, "disabled", True, False, "active"), "active")
        self.assertEqual(probe.classify(True, "enabled", False, False, "inactive"), "inactive")

    @patch.object(probe, "agent", side_effect=OSError("private-error"))
    def test_absence_does_not_hide_unavailability(self, _agent):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.db"
            result = probe.snapshot(path)
            self.assertEqual(result["unavailable"], ["database", "profiles", "services"])
            self.assertFalse(path.exists())
            self.assertNotIn("private-error", json.dumps(result))
            self.assertIn("credentials", result["excluded"])

    @patch.object(probe, "agent", side_effect=OSError)
    def test_no_values_or_writes_empty_and_populated(self, _agent):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.db"
            db = sqlite3.connect(path)
            try:
                db.executescript("""
                    CREATE TABLE device_profiles(name TEXT);
                    CREATE TABLE settings(key TEXT, value TEXT);
                    CREATE TABLE desired_revisions(revision INTEGER);
                """)
                empty = probe.snapshot(path)
                self.assertIn("device_profiles", empty["absent"])
                self.assertNotIn("database", empty["unavailable"])
                db.executescript("""
                    INSERT INTO device_profiles VALUES ('private-label');
                    INSERT INTO settings VALUES ('admin.session_policy','private-policy');
                    INSERT INTO settings VALUES ('admin.password_hash','private-hash');
                    INSERT INTO desired_revisions VALUES (7);
                """)
                before = path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode
                result = probe.snapshot(path)
                self.assertEqual(result, probe.snapshot(path))
                self.assertEqual(result["counts"], dict(device_profiles=1, interface_settings=1,
                                                       desired_revision=7))
                self.assertNotIn("private-", json.dumps(result))
                self.assertEqual(before, (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode))
                self.assertEqual(list(path.parent.iterdir()), [path])
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
