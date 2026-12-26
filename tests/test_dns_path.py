"""Transport boundaries without access to the network."""
import importlib.util
import json
import socket
import unittest
from unittest.mock import patch

if importlib.util.find_spec("dns"):
    import dns.flags
    import dns.message
    import dns.rcode
    import dns_path


@unittest.skipUnless(importlib.util.find_spec("dns"), "requires python3-dnspython")
class ProbeTests(unittest.TestCase):
    def setUp(self):
        factory = patch.object(socket, "socket")
        self.addCleanup(factory.stop)
        self.sock = factory.start().return_value.__enter__.return_value
        self.sock.getsockname.return_value = ("192.0.2.100", 22000)

    def run_probe(self, **kwargs):
        result = dns_path.probe("192.0.2.1", "cache.path.test.", "AAAA", **kwargs)
        self.assertNotIn("cache.path.test", json.dumps(result))
        self.assertNotIn("192.0.2.", json.dumps(result))
        return result

    def response(self, mutate, tcp=False):
        def send(data):
            wire = data
            if tcp:
                self.assertEqual(int.from_bytes(data[:2], "big"), len(data) - 2)
                wire = data[2:]
            response = dns.message.make_response(dns.message.from_wire(wire))
            mutate(response)
            data = response.to_wire()
            if tcp:
                data = len(data).to_bytes(2, "big") + data
                self.sock.recv.side_effect = [bytes([octet]) for octet in data]
            else:
                self.sock.recv.return_value = data

        self.sock.sendall.side_effect = send
        return self.run_probe(tcp=tcp)

    def test_denied_before_send(self):
        self.sock.connect.side_effect = PermissionError(13, "denied")
        result = self.run_probe(tcp=True)
        self.assertEqual((result["phase"], result["errno"]), ("connect", 13))
        self.assertNotIn("sent_ns", result)
        self.sock.sendall.assert_not_called()

    def test_timeout_after_send(self):
        self.sock.recv.side_effect = TimeoutError
        result = self.run_probe()
        self.assertIn("sent_ns", result)
        self.assertEqual(result["phase"], "receive")
        self.assertNotIn("received_ns", result)

    def test_tcp_short_reads_and_negative_response(self):
        result = self.response(lambda r: r.set_rcode(dns.rcode.NXDOMAIN), tcp=True)
        self.assertEqual((result["phase"], result["rcode"]), ("reply", "NXDOMAIN"))
        self.assertEqual((result["family"], result["type"]), (4, "AAAA"))

    def test_tcp_eof(self):
        self.sock.recv.side_effect = [b"\x00\x10", b"xx", b""]
        result = self.run_probe(tcp=True)
        self.assertEqual((result["phase"], result["error"]), ("receive", "EOFError"))

    def test_wrong_id_and_question(self):
        def wrong_id(response):
            response.id ^= 1

        def wrong_name(response):
            response.question = dns.message.make_query("other.path.test.", "AAAA").question

        for mutate in (wrong_id, wrong_name):
            result = self.response(mutate)
            self.assertEqual(result["error"], "mismatched-reply")
            self.assertNotIn("rcode", result)

    def test_invalid_wire(self):
        self.sock.recv.return_value = b"x"
        result = self.run_probe()
        self.assertEqual(result["phase"], "validate")
        self.assertIn("error", result)

    def test_udp_truncated(self):
        def truncate(response):
            response.flags |= dns.flags.TC

        self.assertTrue(self.response(truncate)["truncated"])
        self.sock.sendall.assert_called_once()
