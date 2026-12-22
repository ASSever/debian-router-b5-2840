"""Bounded throughput trials inside the project's disposable Debian 13 KVM guest."""

import argparse
import contextlib
import json
import math
from pathlib import Path
import shutil
import statistics
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cold_path import require_vm
import sqm_lab as lab

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
DURATION = 5
TARGETS = {4: lab.TARGET, 6: "2001:db8:2::2"}
PROFILES = ("direct", "line", "cake", "fq_codel", "cap")



def latency(output):
    times = sorted(float(line.split("time=")[1].split()[0])
                   for line in output.splitlines() if "time=" in line)
    if not times:
        raise ValueError("no RTT samples")
    return dict(p50=statistics.median(times), p95=times[math.ceil(.95*len(times))-1],
                answers=len(times))


def result(data, udp):
    if data.get("error"):
        raise ValueError("iperf3 failed")
    summary = data["end"]["sum_received"]
    rate = summary["bits_per_second"]
    if not math.isfinite(rate) or rate <= 0 or summary["seconds"] < DURATION * .8:
        raise ValueError("invalid or incomplete measurement")
    out = dict(mbps=round(rate / 1e6, 3), seconds=round(summary["seconds"], 3))
    if udp:
        count = summary["packets"]
        lost = summary["lost_packets"]
        if not 0 <= lost < count:
            raise ValueError("invalid UDP counters")
        out.update(jitter_ms=summary["jitter_ms"], loss_pct=100*lost/count,
                   received_pps=round((count-lost) / summary["seconds"], 2))
    else:
        out["retransmits"] = data["end"]["sum_sent"]["retransmits"]
    return out


def ping(host, count):
    return latency(lab.run("ping", "-n", "-c", str(count), "-i", ".08", "-W", "1",
                           host, ns="left"))


@contextlib.contextmanager
def process(role, *argv, capture=False, **kwargs):
    job = sp.Popen(["ip", "netns", "exec", lab.NS[role], *argv],
                   stdout=sp.PIPE if capture else sp.DEVNULL, **kwargs)
    try:
        yield job
    finally:
        if job.poll() is None:
            job.terminate()
            try:
                job.wait(timeout=3)
            except sp.TimeoutExpired:
                job.kill()
                job.wait()


def configure(profile):
    # The line is a separate namespace created by sqm_lab.topology.
    if profile == "direct":
        for interface in ("slowup", "slowdown"):
            lab.run("tc", "qdisc", "del", "dev", interface, "root", ns="line")
    lab.router("nft", "add table ip trial144")
    lab.router("nft", "add chain ip trial144 post { type nat hook postrouting priority srcnat; }")
    lab.router("nft", 'add rule ip trial144 post oifname "enp1s0" ip saddr 198.18.3.0/24 counter masquerade')
    lab.router("nft", "add table inet measured")
    lab.router("nft", "add chain inet measured transit { type filter hook forward priority filter; }")
    lab.router("nft", "add rule inet measured transit ct state established counter")
    if profile in ("cake", "fq_codel", "cap"):
        settings = dict(lab.PROFILE, mode="fq_codel" if profile == "cap" else profile,
                        up_kbit=18000, down_kbit=18000)
        if profile == "cap":
            settings["clients"] = [dict(lab.LIMITED["clients"][0], up_kbit=10000, down_kbit=10000)]
        lab.start(AGENT, settings)


def byte_count(chain):
    rules = json.loads(lab.router("nft", "-j", "list", "chain", "inet", "measured", chain))
    return next(expr["counter"]["bytes"] for item in rules["nftables"] if "rule" in item
                for expr in item["rule"]["expr"] if "counter" in expr)


def measure(profile, family, reverse, streams, size, repeat, *, endpoint=None, chain='transit', target=None):
    host = target or TARGETS[family]
    offered = (50 if size else 100) if profile in ('direct', 'wg', 'proxy') else (7 if size else 25)
    args = ["-c", endpoint or host, "-J", "-t", str(DURATION), "-O", "1", "-P", str(streams),
            "-b", str(offered*1000000//streams)]
    if size:
        args += ["-u", "-l", str(size)]
    if reverse:
        args += ["-R"]
    idle_rtt = ping(host, 5)
    before = byte_count(chain)
    free = shutil.disk_usage("/").free
    cpu, idle, avail = lab.usage()
    with process("server", lab.IPERF, "-s", "-1", "-B", host) as server:
        time.sleep(.25)
        if server.poll() is not None:
            raise RuntimeError("no listener")
        with process("left", lab.IPERF, *args, capture=True) as client:
            time.sleep(1.25)
            loaded = ping(host, 48)
            output, _ = client.communicate(timeout=10)
            if client.returncode or server.wait(timeout=4):
                raise RuntimeError("iperf3 did not complete")
    total, unused, remaining = lab.usage()
    delta = byte_count(chain)-before
    if delta < 100000:
        raise RuntimeError("insufficient tracked traffic")
    record = dict(profile=profile, ip=family, reverse=reverse, streams=streams,
                  udp_bytes=size, run=repeat, offered_mbps=offered, tracked_bytes=delta,
                  idle_ms=idle_rtt, loaded_ms=loaded, cpu_pct=round(100*(1-(unused-idle)/(total-cpu)), 2),
                  available_kib=remaining, ram_delta_kib=avail-remaining,
                  disk_delta_bytes=free-shutil.disk_usage("/").free, **result(json.loads(output), size))
    print(json.dumps(record, sort_keys=True), flush=True)


def series(profile):
    with lab.topology(shared=True):
        original = lab.router("tc", "-j", "qdisc", "show")
        configure(profile)
        try:
            for repeat in range(1, 4):
                for family in TARGETS:
                    for reverse in (False, True):
                        cases = [(2, 0)] if profile != "direct" else [
                            (1, 0), (4, 0), (1, 512), (1, 1200)]
                        for streams, size in cases:
                            measure(profile, family, reverse, streams, size, repeat)
        finally:
            lab.stop()
        if lab.router("tc", "-j", "qdisc", "show") != original:
            raise RuntimeError("router queues differ after cleanup")


if __name__ == "__main__":
    require_vm()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated", choices=PROFILES, required=True)
    series(parser.parse_args().isolated)
