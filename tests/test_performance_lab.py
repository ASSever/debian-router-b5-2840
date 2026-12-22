import unittest
from unittest.mock import patch

import cold_path
from performance_lab import latency, result


class Receiver:
    def __init__(self, data):
        self.data = data
        self.reply = None

    def recv_into(self, buffer):
        chunk = self.recv(min(len(buffer), 3))
        buffer[:len(chunk)] = chunk
        return len(chunk)

    def recv(self, count):
        chunk, self.data = self.data[:count], self.data[count:]
        return chunk

    def sendall(self, message):
        self.reply = message


class PerformanceTests(unittest.TestCase):
    @patch.object(cold_path, "BLOCK", b"data")
    @patch.object(cold_path, "SIZE", 8)
    def test_fragmented_read_and_integrity(self):
        receiver = Receiver(b"datadata")
        cold_path.receive(receiver)
        self.assertEqual(receiver.reply, b"OK")
        for data in (b"data", b"databaaa", b"datadata!"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                cold_path.receive(Receiver(data))

    def test_latency_uses_received_packets_and_nearest_rank(self):
        sample = "\n".join(f"time={n} ms" for n in range(20, 0, -1))
        self.assertEqual(latency(sample), dict(p50=10.5, p95=19, answers=20))
        with self.assertRaises(ValueError):
            latency("no replies")

    def test_received_udp_load_and_loss(self):
        received = dict(seconds=5, bits_per_second=1000000, jitter_ms=.5,
                        packets=1000, lost_packets=5)
        data = {"end": {"sum_received": received}}
        self.assertEqual(result(data, True), dict(seconds=5, mbps=1, jitter_ms=.5,
                                                 loss_pct=.5, received_pps=199))
        for bad in (dict(seconds=2), dict(bits_per_second=float("nan")),
                    dict(lost_packets=-1), dict(packets=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                result({"end": {"sum_received": {**received, **bad}}}, True)

    def test_tcp_uses_receiver_bitrate(self):
        data = {"end": {"sum_received": dict(seconds=5, bits_per_second=90000000),
                        "sum_sent": dict(bits_per_second=100000000, retransmits=3)}}
        self.assertEqual(result(data, False), dict(seconds=5, mbps=90, retransmits=3))
        with self.assertRaises(ValueError):
            result({"error": "connection refused"}, False)

    @patch.object(cold_path, "run", return_value="none")
    @patch.object(cold_path.os, "geteuid", create=True, return_value=0)
    def test_host_rejected_before_setup(self, uid, run):
        with self.assertRaises(SystemExit):
            cold_path.require_vm()
        run.assert_called_once_with("systemd-detect-virt", "--vm")
