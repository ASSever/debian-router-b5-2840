import unittest

from physical_links import COUNTERS, compare, read_port


class PhysicalLinks(unittest.TestCase):
    def setUp(self):
        self.first = {"index": 3, "carrier_changes": 1, "stats": dict.fromkeys(COUNTERS, 10)}

    def test_drops_are_reported_separately(self):
        stats = dict(self.first["stats"], rx_dropped=11, rx_packets=25)
        diff = compare(self.first, dict(self.first, stats=stats))["delta"]
        self.assertEqual((diff["rx_packets"], diff["rx_errors"], diff["rx_dropped"]), (15, 0, 1))

    def test_interrupted_samples(self):
        for update in ({"index": 4}, {"carrier_changes": 3},
                       {"stats": dict(self.first["stats"], rx_packets=0)}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                compare(self.first, dict(self.first, **update))

    def test_reject_paths(self):
        for name in (".", "..", "/foo", "a/b", "a" * 16):
            with self.assertRaises(ValueError):
                read_port(name)
