"""Offline tests for the mandatory WAN ingress policy and release integration."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from scripts import management_guard as guard
from scripts import upgrade_guard as upgrade


NAMES = {"wan": "uplink0", "lan": "home0", "management": "console0", "restricted": False}


class ManagementGuardTests(unittest.TestCase):
    def test_role_swap_denies_both_physical_ports_until_decision(self):
        for lan, wan in (("uplink0", "home0"), ("home0", "uplink0")):
            rules = guard.policy(dict(NAMES, lan=lan, wan=wan, restricted=True), {2022})
            for name in (lan, wan, "br-router-lan", "ppp0", "router-wan-vlan", "backup0", "unknown0"):
                self.assertNotIn(name, rules)
            for name in ("lo", "console0"):
                self.assertIn(f'iifname "{name}" return', rules)
            self.assertIn("tcp dport 2022 drop", rules)
            self.assertNotIn("udp", rules)
            self.assertNotIn("forward", rules)
            self.assertNotIn("\nct state established return", rules)

    def test_alternate_ssh_path_must_have_management_address_and_return_route(self):
        link = '[{"addr_info":[{"local":"192.0.2.2","scope":"global"}]}]'
        session = '0 0 192.0.2.2:2022 192.0.2.3:12345'
        route = '[{"dev":"console0"}]'
        with patch.object(guard, "run", side_effect=[link, session, route]):
            guard.check_access("console0", {2022})
        for sockets, answer in (("", route), (session.replace(":2022", ":8443"), route),
                                (session.replace(".2:2022", ".4:2022"), route),
                                (session, '[{"dev":"home0"}]')):
            with patch.object(guard, "run", side_effect=[link, sockets, answer]):
                with self.assertRaises(RuntimeError):
                    guard.check_access("console0", {2022})

    def test_only_trusted_ingress_and_responses_bypass_denial(self):
        policy = guard.policy(NAMES, {2222})
        self.assertIn("table inet debian_router_management", policy)
        self.assertIn("hook input priority -15", policy)
        self.assertNotIn("ip daddr", policy)
        self.assertNotIn("uplink0", policy)
        self.assertNotIn("ppp0", policy)
        self.assertNotIn("router-wan-vlan", policy)
        for name in ("lo", "home0", "console0", "br-router-lan"):
            self.assertIn(f'iifname "{name}" return', policy)
        self.assertLess(policy.index("ct direction reply ct state established return"),
                        policy.index("tcp dport 22 drop"))
        for port in (22, 2222, 80, 443, 8080, 8081, 8443):
            self.assertIn(f"tcp dport {port} drop", policy)

    def test_custom_ssh_and_running_listener_ports(self):
        self.assertEqual(guard.ssh_ports("port 222\nlistenaddress [::]:2222\n"), {222, 2222})
        for text in ("", "port 0", "port 65536", "port invalid"):
            with self.assertRaises(ValueError):
                guard.ssh_ports(text)
        sockets = """LISTEN 0 128 [::]:1022 [::]:* users:(("sshd",pid=20,fd=4))
LISTEN 0 64 0.0.0.0%eth1:9443 0.0.0.0:* users:(("router-api",pid=21,fd=6))
LISTEN 0 64 0.0.0.0:9000 0.0.0.0:* users:(("other",pid=22,fd=7))"""
        self.assertEqual(guard.listener_ports(sockets), {1022, 9443})

    def test_atomic_load_and_readback_are_both_mandatory(self):
        rules = guard.policy(NAMES, set())
        with patch.object(guard, "current", side_effect=["", rules]), patch.object(guard, "run") as run:
            guard.enforce(rules, False)
            check, apply = run.call_args_list
            self.assertEqual(check.args, (guard.NFT, "-c", "-f", "-"))
            self.assertEqual(apply.args, (guard.NFT, "-f", "-"))
            self.assertEqual(check.kwargs, apply.kwargs)
            self.assertNotIn("flush ruleset", check.kwargs["data"])
        with patch.object(guard, "current", return_value=""), patch.object(guard, "run"):
            with self.assertRaises(RuntimeError):
                guard.enforce(rules, False)
        with patch.object(guard, "current", return_value=""), patch.object(guard, "run") as run:
            run.side_effect = subprocess.CalledProcessError(1, ["nft"])
            with self.assertRaises(subprocess.CalledProcessError):
                guard.enforce(rules, False)
            self.assertEqual(run.call_count, 1)

    def test_foreign_table_and_read_only_verification(self):
        first = f"table inet {guard.TABLE}"
        with patch.object(guard, "run", side_effect=[first, first + " {\n chain input {\n"]):
            with self.assertRaises(ValueError):
                guard.enforce(guard.policy(NAMES, set()), False)
        with patch.object(guard, "current", return_value=""), patch.object(guard, "run") as run:
            with self.assertRaises(RuntimeError):
                guard.enforce(guard.policy(NAMES, set()), True)
            run.assert_not_called()

    def test_gate_is_mandatory_even_without_optional_firewall(self):
        unit = upgrade.management_unit(Path("/opt/example")).decode()
        self.assertIn("DefaultDependencies=no", unit)
        self.assertIn("Before=network-pre.target systemd-networkd.service", unit)
        self.assertIn("After=local-fs.target nftables.service debian-router-upgrade-boot.service", unit)
        self.assertEqual(upgrade.NETWORK_GATE.parent.name, "systemd-networkd.service.requires")
        self.assertNotIn("Condition", unit)
        installer = Path("install.sh").read_text()
        self.assertLess(installer.index('guard protect "$release_dir"'), installer.index("guard activation"))
        self.assertIn("management_guard.py", Path("scripts/package.sh").read_text())
