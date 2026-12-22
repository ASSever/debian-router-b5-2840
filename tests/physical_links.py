"""Read-only Ethernet observations for the step 143 manual test, not a path verdict."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import time

COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors",
            "tx_errors", "rx_dropped", "tx_dropped", "rx_missed_errors")


def read_port(name, root=Path("/sys/class/net")):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", name):
        raise ValueError("invalid interface name")
    path = root / name
    if not (path / "device").is_dir() or (path / "wireless").exists():
        raise ValueError("expected a hardware Ethernet device")

    def number(field):
        return int((path / field).read_text().strip())

    if number("type") != 1 or number("carrier") != 1:
        raise ValueError("expected Ethernet with carrier")
    speed = number("speed")
    duplex = (path / "duplex").read_text().strip()
    if speed <= 0 or duplex not in ("half", "full"):
        raise ValueError("unknown negotiation")
    return {
        "index": number("ifindex"), "driver": (path / "device/driver").resolve(strict=True).name,
        "speed_mbps": speed, "duplex": duplex, "mtu": number("mtu"),
        "carrier_changes": number("carrier_changes"),
        "stats": {key: number("statistics/" + key) for key in COUNTERS},
    }


def compare(first, last):
    before, after = dict(first), dict(last)
    start, end = before.pop("stats"), after.pop("stats")
    if before != after:
        raise ValueError("interface or link changed during sample")
    delta = {key: end[key] - start[key] for key in COUNTERS}
    if min(delta.values()) < 0:
        raise ValueError("counter reset during sample")
    return {**after, "delta": delta}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wan")
    parser.add_argument("lan")
    parser.add_argument("--seconds", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 120 or args.wan == args.lan:
        parser.error("use distinct ports and 1 to 120 seconds")
    detector = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True)
    if detector.returncode != 1 or detector.stdout.strip() != "none":
        parser.error("physical Linux host required")
    ports = {"wan": args.wan, "lan": args.lan}
    try:
        start = time.monotonic()
        first = {role: read_port(name) for role, name in ports.items()}
        if first["wan"]["index"] == first["lan"]["index"]:
            raise ValueError("same device")
        time.sleep(args.seconds)
        result = {role: compare(first[role], read_port(name)) for role, name in ports.items()}
        result["elapsed_s"] = round(time.monotonic() - start, 3)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
