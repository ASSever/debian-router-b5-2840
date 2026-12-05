from pathlib import Path
import tempfile
import unittest

from config_inventory import ROOT, Resource, check_backup, observe, read_registry, unlisted_network_files


class ConfigInventoryTest(unittest.TestCase):
    def setUp(self):
        self.inventory = (ROOT / "docs/config-inventory.md").read_text(encoding="utf-8")
        self.registry = read_registry(self.inventory)

    def test_backup_covers_only_registered_paths(self):
        source = (ROOT / "backend/internal/privilegedagent/backup.go").read_text(encoding="utf-8")
        check_backup(self.registry, source)
        with self.assertRaisesRegex(ValueError, "lacks router ownership"):
            check_backup(self.registry, 'var backupPaths = []string{\n "etc/resolv.conf",\n}')

    def test_duplicates_fail_across_owners_and_numeric_spellings(self):
        cases = [
            "| mark | `16777216` | conditional | other owner | — |",
            "| rule | `ipv4:024224` | conditional | other owner | — |",
            "| link | `/etc/systemd/network/20-lan.network` | external | other owner | — |",
        ]
        for row in cases:
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "duplicate"):
                read_registry(self.inventory.replace("\n\nПод `/opt", f"\n{row}\n\nПод `/opt", 1))

    def test_external_network_files_and_markers_are_observed_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            network = root / "etc/systemd/network"
            network.mkdir(parents=True)
            foreign = network / "05-management.network"
            foreign.write_bytes(b"[Match]\nName=mgmt0\n")
            dropin = network / "20-lan.network.d"
            dropin.mkdir()
            (dropin / "40-custom.conf").write_bytes(b"[Network]\n")
            lan = network / "20-lan.network"
            entry = self.registry[("file", "/etc/systemd/network/20-lan.network")]
            self.assertEqual(observe(root, entry), "absent")
            lan.write_bytes(foreign.read_bytes())
            self.assertEqual(observe(root, entry), "foreign-marker")
            lan.write_bytes(b"# router-lan-legacy\n")
            self.assertEqual(observe(root, entry), "foreign-marker")
            lan.write_bytes(b"# router-lan metadata\n")
            self.assertEqual(observe(root, entry), "marker-matches")
            external = Resource("file", "/etc/systemd/network/05-management.network", "external", "")
            self.assertEqual(observe(root, external), "external")
            self.assertEqual(list(unlisted_network_files(root, self.registry)), [
                "/etc/systemd/network/05-management.network",
                "/etc/systemd/network/20-lan.network.d/40-custom.conf",
            ])
            self.assertEqual(foreign.read_bytes(), b"[Match]\nName=mgmt0\n")


if __name__ == "__main__":
    unittest.main()
