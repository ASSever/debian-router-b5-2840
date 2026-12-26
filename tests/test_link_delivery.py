import unittest

from link_delivery import compare, delivery, endpoint, measure
from link_window import difference


class EndpointTests(unittest.TestCase):
    def test_duplicates_cannot_hide_missing_tail(self):
        counts = delivery(5, [0, 3, 1, 1, 2])
        self.assertEqual(counts, {"sent": 5, "received": 5, "unique": 4,
                                  "lost": 1, "loss": .2, "duplicates": 1, "reordered": 2})

    def test_idle_and_total_loss(self):
        self.assertIsNone(delivery(0, [])["loss"])
        self.assertEqual(delivery(20, [])["loss"], 1)

    def test_impossible_sequence(self):
        for value in (-1, 3):
            with self.assertRaises(ValueError):
                delivery(3, [0, 1, value])

    def test_independent_directions(self):
        window = {"tag": "paired", "mode": "both"}
        first = dict(router=True, complete=True, sent=2, arrivals=[0, 0], window=window)
        last = dict(router=False, complete=True, sent=3, arrivals=[0, 1], window=window)
        counts = compare(first, last)
        self.assertEqual(counts["incoming"]["lost"], 2)
        self.assertEqual(counts["outgoing"]["lost"], 0)
        for override in (dict(complete=False), dict(sent=0), dict(router=True),
                         dict(window=dict(window, tag="different"))):
            with self.assertRaises(ValueError):
                compare(first, dict(last, **override))
        with self.assertRaises(ValueError):
            compare(dict(first, change={"break": "counter-reset"}), last)

    def test_invalid_inputs_before_traffic(self):
        for a, b in [(("192.0.2.1", 53), ("192.0.2.2", 24000)),
                     (("192.0.2.1", 24000), ("192.0.2.1", 24001)),
                     (("192.0.2.1", 24000), ("203.0.113.1", 24001))]:
            with self.assertRaises(ValueError):
                endpoint(a, b, "unused")
        for size, duration in [(8, 2), (16, 0), (16, 31)]:
            with self.assertRaises(ValueError):
                measure(None, bytes(size), True, "both", duration)


class StatisticsTests(unittest.TestCase):
    def setUp(self):
        self.first = dict(link={"index": 4, "carrier_changes": 2}, monotonic_ns=10,
                          counters=dict(rx_dropped=11, rx_missed_errors=5, cpu_idle=22, cpu_total=30))
        self.last = dict(self.first, monotonic_ns=20,
                         counters=dict(rx_dropped=15, rx_missed_errors=5, cpu_idle=25, cpu_total=35))

    def test_separate_counters_missing_and_zero(self):
        self.last["counters"]["nic.resets"] = 4
        result = difference(self.first, self.last)
        self.assertEqual(result["cpu_busy_percent"], 40)
        self.assertEqual(result["delta"]["rx_dropped"], 4)
        self.assertEqual(result["delta"]["rx_missed_errors"], 0)
        self.assertIsNone(result["delta"]["nic.resets"])

    def test_generation_or_clock_change_breaks_series(self):
        for update in (dict(index=5), dict(carrier_changes=4)):
            last = dict(self.last, link=dict(self.last["link"], **update))
            self.assertEqual(difference(self.first, last), {"break": "link-generation"})
        self.assertEqual(difference(self.first, self.first), {"break": "time"})

    def test_single_counter_restart_breaks_series(self):
        self.last["counters"]["rx_dropped"] = 2
        self.assertEqual(difference(self.first, self.last),
                         {"break": "counter-reset", "field": "rx_dropped"})
