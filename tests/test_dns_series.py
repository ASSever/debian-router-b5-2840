import unittest
from unittest import mock

import dns.message
import dns.rrset

import dns_series as check


class Measurements(unittest.TestCase):
    def test_exact_record(self):
        q = dns.message.make_query("router.home.arpa.", "A")
        r = dns.message.make_response(q)
        expected = "192.0.2.1"
        self.assertEqual(check.outcome(q, r, expected), "wrong-answer")
        r.answer.append(dns.rrset.from_text("other.home.arpa.", 10, "IN", "A", expected))
        self.assertEqual(check.outcome(q, r, expected), "wrong-answer")
        r.answer[:] = [dns.rrset.from_text("router.home.arpa.", 10, "IN", "A", expected)]
        self.assertEqual(check.outcome(q, r, expected), "ok")
        self.assertEqual(check.outcome(q, r, "192.0.2.2"), "wrong-answer")
        r.flags |= dns.flags.TC
        self.assertEqual(check.outcome(q, r, expected), "truncated")
        r.flags &= ~dns.flags.TC
        r.set_rcode(dns.rcode.SERVFAIL)
        self.assertEqual(check.outcome(q, r, expected), "SERVFAIL")
        r.id ^= 1
        self.assertEqual(check.outcome(q, r, expected), "mismatch")

    def test_nearest_rank_for_successes(self):
        errors = [("timeout", 2000), ("wrong-answer", 200)]
        r = check.summarize(errors + [("ok", i) for i in range(100, 0, -1)])
        self.assertEqual(r, dict(received=100, errors={"timeout": 1, "wrong-answer": 1},
                                 p50_ms=50, p95_ms=95, max_ms=100))
        self.assertIsNone(check.summarize(errors)["p50_ms"])

    def test_no_hidden_retry(self):
        for tcp in (False, True):
            with mock.patch.object(dns.query, "tcp" if tcp else "udp", side_effect=TimeoutError) as ask:
                status, _ = check.measure("192.0.2.1", "router.home.arpa.", tcp, "192.0.2.1")
                self.assertEqual(status, "timeout")
                ask.assert_called_once()

    @mock.patch("builtins.print")
    @mock.patch("dns_series.time.sleep")
    @mock.patch("dns_series.measure", return_value=("ok", 1))
    def test_unique_cache_misses_and_threshold(self, measure, sleep, output):
        check.series("192.0.2.1", upstream=True)
        self.assertEqual(len({c.args[1] for c in measure.call_args_list}), 600)
        self.assertEqual(sum(c.args[2] for c in measure.call_args_list), 300)
        self.assertEqual(output.call_count, 6)
        self.assertEqual(sleep.call_count, 600)
        measure.return_value = ("timeout", 2000)
        with self.assertRaises(RuntimeError):
            check.series("192.0.2.1")
