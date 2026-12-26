"""Read Linux statistics for a bounded delivery experiment. Never configure a link."""
import json
from pathlib import Path
import re
import subprocess
import time

from physical_links import COUNTERS, read_port

EXTRA = ("rx_nohandler", "rx_over_errors", "rx_fifo_errors", "rx_crc_errors")
NIC = ("rx_missed", "broadcast", "multicast", "unicast", "align_errors", "tx_underrun", "resets")


def command(*args):
    try:
        return subprocess.check_output(args, timeout=2, text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""


def optional_number(path):
    try:
        return int(path.read_text())
    except (OSError, ValueError):
        return None


def read_device(name, *, virtual=False):
    path = Path("/sys/class/net") / name
    if not virtual:
        return read_port(name)
    if command("systemd-detect-virt", "--vm").strip() != "kvm":
        raise ValueError("virtual link measurements require the KVM fixture")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", name):
        raise ValueError("invalid test interface")
    if (path / "carrier").read_text().strip() != "1":
        raise ValueError("test link down")
    return dict(index=int((path / "ifindex").read_text()), driver="virtual",
                carrier_changes=int((path / "carrier_changes").read_text()),
                mtu=int((path / "mtu").read_text()), speed_mbps=None, duplex=None,
                stats={k: int((path / "statistics" / k).read_text()) for k in COUNTERS})


def sample(name, *, virtual=False):
    start = time.monotonic_ns()
    link = read_device(name, virtual=virtual)
    path = Path("/sys/class/net") / name
    stats = link.pop("stats")
    stats.update((key, optional_number(path / "statistics" / key)) for key in EXTRA)
    output = command("ethtool", "-S", name)
    values = dict(re.findall(r"^\s*(\w+):\s*(\d+)\s*$", output, re.MULTILINE))
    for key in NIC:
        stats["nic." + key] = int(values[key]) if key in values else None

    # Keep parent and child qdiscs separate. Their drops can count the same packet.
    queues = command("tc", "-s", "-j", "qdisc", "show", "dev", name)
    queue_ids = []
    for item in json.loads(queues or "[]"):
        key = ".".join([item.get("parent", "root"), item["kind"], item["handle"]])
        if key in queue_ids:
            raise ValueError("ambiguous queue identity")
        queue_ids.append(key)
        stats["qdisc." + key] = item.get("drops")

    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    stats["cpu_total"] = sum(cpu)
    stats["cpu_idle"] = cpu[3] + cpu[4]
    softnet = Path("/proc/net/softnet_stat").read_text().splitlines()
    for i, row in enumerate(softnet):
        stats[f"softnet.{i}"] = int(row.split()[1], 16)
    temps = {}
    for zone in Path("/sys/class/thermal").glob("thermal_zone*"):
        label = (zone / "type").read_text().strip()
        temps[zone.name + "." + label] = optional_number(zone / "temp")
    link["queues"] = sorted(queue_ids) if queues else None
    link["boot"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if int((path / "ifindex").read_text()) != link["index"]:
        raise ValueError("link replaced while sampling")
    return dict(link=link, counters=stats, temperature_mC=temps, time_ns=time.time_ns(),
                monotonic_ns=start, read_ns=time.monotonic_ns() - start)


def difference(first, last):
    if first["link"] != last["link"]:
        return {"break": "link-generation"}
    duration = last["monotonic_ns"] - first["monotonic_ns"]
    if duration <= 0:
        return {"break": "time"}
    delta = {}
    a, b = first["counters"], last["counters"]
    for key in sorted(a.keys() | b.keys()):
        if a.get(key) is None or b.get(key) is None:
            delta[key] = None
        elif b[key] < a[key]:
            return {"break": "counter-reset", "field": key}
        else:
            delta[key] = b[key] - a[key]
    total, idle = delta.get("cpu_total"), delta.get("cpu_idle")
    cpu = None
    if total and idle is not None and idle <= total:
        cpu = round(100 * (total - idle) / total, 2)
    return dict(elapsed_ns=duration, delta=delta, cpu_busy_percent=cpu)
