"""External step 190 observer for an isolated pair of test Ethernet segments.

Run OUTSIDE the rebooting router. No packet capture, raw socket or host route
changes. Only the fixed synthetic destinations below are generated. The JSON
lines contain event times, sequence numbers and counts, never packet bytes.
"""
import argparse
from collections import Counter
import ipaddress
import json
import multiprocessing as mp
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import time

PACK = struct.pack
LAN_MAC = bytes.fromhex("020000000101")
WAN_MAC = bytes.fromhex("020000000201")
PEER_MAC = bytes.fromhex("020000000202")
MON_MAC = bytes.fromhex("020000000299")
TARGETS = ("198.51.100.108", "2001:db8:99::108")
STEP = .025


def checksum(raw):
    raw += b"\x00" * (len(raw) % 2)
    s = sum(struct.unpack("!%dH" % (len(raw) // 2), raw))
    while s > 65535:
        s = (s & 65535) + (s >> 16)
    return 65535 - s


def addr(text):
    return ipaddress.ip_address(text).packed


def ipv4(src, dst, proto, payload):
    h = PACK("!BBHHHBBH", 69, 0, 20 + len(payload), 1, 0, 8, proto, 0) + src + dst
    return b"\x08\x00" + h[:10] + PACK("!H", checksum(h)) + h[12:] + payload


class Station:
    def __init__(self, tag, role):
        self.tag = tag
        self.role = role
        self.seq = 0
        self.ip = addr(f"192.0.2.{100 + role}")
        self.ip6 = addr(f"2001:db8:64:1::{100 + role}")
        self.mac = bytes.fromhex("02000000010" + str(2 + role))

    def probes(self):
        self.seq += 1
        data = self.tag + PACK("!BI", self.role, self.seq)
        if self.role == 2:
            yield self.ping(WAN_MAC + MON_MAC, addr("100.76.10.99"), addr("100.76.10.100"), data)
            return
        ethernet = LAN_MAC + self.mac
        yield self.ping(ethernet, self.ip, addr("192.0.2.1"), data)
        for src, dst in zip((self.ip, self.ip6), map(addr, TARGETS)):
            size = 8 + len(data)
            udp = PACK("!HHHH", 10000 + self.seq % 50000, 9110 + self.role, size, 0) + data
            pseudo = src + dst + PACK("!HH", 17, size)
            udp = udp[:6] + PACK("!H", checksum(pseudo + udp) or 65535) + data
            if len(src) == 4:
                yield ethernet + ipv4(src, dst, 17, udp)
            else:
                h = PACK("!IHBB", 6 << 28, size, 17, 8)
                yield ethernet + b"\x86\xdd" + h + src + dst + udp

    def ping(self, ethernet, src, dst, data):
        body = PACK("!BBHHH", 8, 0, 0, 190 + self.role, self.seq % 65536) + data
        msg = body[:2] + PACK("!H", checksum(body)) + body[4:]
        return ethernet + ipv4(src, dst, 1, msg)


def send(sock, target, header, tag, role, pipe, end):
    station = Station(tag, role)
    clock = time.monotonic
    then = deadline = clock()
    worst = 0
    while clock() < end:
        tick = clock()
        worst = max(worst, tick - then)
        then = tick
        # A two-port source range avoids falling back to ephemeral ports
        # on Linux. Keep both return paths open on a stateful host firewall.
        if header and station.seq % 40 == 0:
            sock.sendto(b"", (target[0], target[1] + 1))
        for packet in station.probes():
            sent = sock.sendto(header + packet, target)
            if sent != len(header) + len(packet):
                raise OSError("short transmission")
        if station.seq % 8 == 0:
            pipe.send((station.seq, round(worst * 1000, 2)))
            worst = 0
        deadline = max(tick, deadline) + STEP
        time.sleep(max(0, deadline - clock()))


def decode(frame, tag, wan):
    i = frame.find(tag)
    if i < 0:
        return None
    role, seq = struct.unpack_from("!BI", frame, i + len(tag))
    if frame[12:14] == b"\x08\x00" and frame[23] == 1 and frame[34] == 0:
        assert i == 42 and role in ((2,) if wan else (0, 1))
        assert frame[6:12] == (WAN_MAC if wan else LAN_MAC)
        return ("selected_link", "control_link", "wan_link")[role], seq
    # A route can disappear during shutdown. ICMP then quotes the
    # marked datagram back to its source. Account for it separately.
    if not wan and role in (0, 1) and frame[6:12] == LAN_MAC:
        if (frame[12:14] == b"\x08\x00" and frame[23] == 1
                and frame[34] in (3, 11) and i == 70):
            return "error4", seq
        if (frame[12:14] == b"\x86\xdd" and frame[20] == 58
                and frame[54] in (1, 2, 3) and i == 110):
            return "error6", seq
    assert wan and i in (42, 62) and frame[:6] == MON_MAC and role in (0, 1), (
        "unexpected test marker", wan, role, i, frame[12:14].hex(), frame[23], frame[20], frame[34], frame[54])
    family = "4" if i == 42 else "6"
    assert frame[i-6:i-4] == PACK("!H", 9110 + role)
    if frame[6:12] == PEER_MAC:
        assert role == 0
        return "tunnel" + family, seq
    assert frame[6:12] == WAN_MAC
    return ("direct" if role == 0 else "control") + family, seq


def classify(frame, tag, wan):
    try:
        return decode(frame, tag, wan)
    except (AssertionError, IndexError, struct.error):
        # Keep collecting both flows. Even one unclassified test marker
        # makes the run inconclusive. Record only non-sensitive metadata.
        link = "wan" if wan else "lan"
        i = frame.find(tag)
        role = frame[i + len(tag):i + len(tag) + 1].hex()
        header = "unknown"
        if frame[12:14] == b"\x08\x00" and len(frame) >= 35:
            header = f"v4-{frame[23]}-{frame[34]}"
        elif frame[12:14] == b"\x86\xdd" and len(frame) >= 55:
            header = f"v6-{frame[20]}-{frame[54]}"
        return f"unknown-{link}-{role}-{i}-{header}", 0


def observe(args):
    tag = secrets.token_bytes(12)
    start = time.monotonic()
    stop = start + args.seconds
    workers, pipes, ports = [], [], []
    for port, vni in [(42192, 1901), (42190, 1902)]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        sock.bind((args.local, port))
        if os.name == "nt":
            # Keep sending during a planned reboot, when this same remote
            # UDP port may temporarily report ICMP port unreachable.
            import ctypes
            disabled = ctypes.c_uint32(0)
            written = ctypes.c_uint32()
            result = ctypes.windll.ws2_32.WSAIoctl(
                ctypes.c_size_t(sock.fileno()), ctypes.c_uint32(0x9800000C),
                ctypes.byref(disabled), 4, None, 0, ctypes.byref(written), None, None)
            if result:
                raise OSError("could not initialize UDP observer")
        header = PACK("!II", 8 << 24, vni << 8) if args.vxlan else b""
        target = (args.remote, port if args.vxlan else port + 1)
        ports.append((sock, target, header))
    for role in range(3):
        rx, tx = mp.Pipe(duplex=False)
        proc = mp.Process(target=send, args=(*ports[int(role == 2)], tag, role, tx, stop), daemon=True)
        proc.start()
        workers.append(proc)
        pipes.append(rx)
    stats, first, last = Counter(), {}, {}
    stamp = prev = time.monotonic()
    max_gap = 0
    tx = [0, 0, 0]
    while time.monotonic() < stop - 1:
        ready, _, _ = select.select([p[0] for p in ports], [], [], .01)
        now = time.monotonic()
        max_gap = max(max_gap, (now - prev) * 1000)
        prev = now
        for sock, target, header in ports:
            if sock not in ready:
                continue
            frame, sender = sock.recvfrom(2048)
            if sender not in (target, (target[0], target[1] + int(bool(header)))) or not frame.startswith(header):
                continue
            event = classify(frame[len(header):], tag, sock is ports[1][0])
            if event:
                name, seq = event
                stats[name] += 1
                t = round(now - start, 4)
                first.setdefault(name, [t, seq])
                last[name] = [t, seq]
        if now - stamp >= .5:
            for i, rx in enumerate(pipes):
                if not workers[i].is_alive():
                    raise RuntimeError("sender exited")
                while rx.poll():
                    tx[i], gap = rx.recv()
                    max_gap = max(gap, max_gap)
            print(json.dumps(dict(t=round(now-start, 3), utc=time.time(), tx=tx, gap_ms=round(max_gap, 2),
                                  counts=stats, first=first, last=last)), flush=True)
            stamp, max_gap = now, 0
            stats, first, last = Counter(), {}, {}
            if args.stop.exists():
                break
    for worker in workers:
        worker.terminate()
        worker.join(2)
    for sock, _, _ in ports:
        sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", default="127.0.0.1")
    parser.add_argument("--remote", default="127.0.0.1")
    parser.add_argument("--vxlan", action="store_true")
    parser.add_argument("--seconds", type=int, default=1200)
    parser.add_argument("--stop", type=Path, required=True)
    opt = parser.parse_args()
    if not __debug__ or opt.stop.exists() or not 10 <= opt.seconds <= 3600:
        parser.error("require assertions, a fresh stop file and a bounded duration")
    for value in (opt.local, opt.remote):
        ip = ipaddress.IPv4Address(value)
        if not (ip.is_private and not ip.is_unspecified) or not opt.vxlan and not ip.is_loopback:
            parser.error("use an isolated test pair or the local VM sockets")
    observe(opt)
