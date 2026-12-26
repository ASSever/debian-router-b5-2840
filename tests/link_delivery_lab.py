"""Verify delivery accounting on the disposable two-segment KVM fixture."""
import contextlib
import json
from pathlib import Path
import secrets
import subprocess as sp
import sys

from link_delivery import compare
from link_window import difference, sample
from regression_lab import guard

LINKS = {
    "lan": ("enp2s0", "192.0.2.1", "192.0.2.100"),
    "wan": ("enp1s0", "100.76.10.100", "100.76.10.1"),
}


def trial(side, mode, *, loss=0, port=None):
    device, local, peer = LINKS[side]
    port = str(port or (20000 + secrets.randbelow(9000)))
    other = str(int(port) + 1)
    command = [sys.executable, "-B", str(Path(__file__).with_name("link_delivery.py"))]
    common = [secrets.token_hex(16), mode, "--seconds", "2"]
    with sp.Popen([*command, device, local, port, peer, other, *common, "--router", "--virtual"],
                  stdout=sp.PIPE, text=True) as server:
        try:
            output = sp.check_output(["ip", "netns", "exec", "stage67-" + side, *command,
                                      "peer", peer, other, local, port, *common], timeout=12)
            data = server.communicate(timeout=6)[0]
            assert server.returncode == 0
        finally:
            if server.poll() is None:
                server.kill()
    router = json.loads(data)
    result = compare(router, json.loads(output))
    assert "break" not in router["change"]
    print(side, mode, result, flush=True)
    assert result["incoming"]["lost"] == loss and result["outgoing"]["lost"] == 0
    for path in result.values():
        assert path["duplicates"] == path["reordered"] == 0
    assert sum(x["sent"] for x in result.values()) >= {"idle": 0, "incoming": 750, "both": 1500}[mode]


def known_loss():
    name = "delivery_" + secrets.token_hex(5)
    port = 20000 + secrets.randbelow(9000)
    # UDP header + window ID + direction byte, then a 32-bit sequence number.
    rules = f"""create table ip {name}
add chain ip {name} rx {{ type filter hook input priority 0; }}
add rule ip {name} rx iifname "enp2s0" ip saddr 192.0.2.100 ip daddr 192.0.2.1 udp sport {port+1} udp dport {port} udp length 1008 @th,200,32 {{ 7, 37, 701 }} counter drop
"""
    sp.run(["nft", "-f", "-"], input=rules, text=True, check=True)
    try:
        trial("lan", "incoming", loss=3, port=port)
        counters = sp.check_output(["nft", "list", "table", "ip", name], text=True)
        assert "counter packets 3 " in counters
    finally:
        sp.check_call(["nft", "delete", "table", "ip", name])
    trial("lan", "incoming")


@contextlib.contextmanager
def temporary_link(name):
    other = name + "p"
    sp.check_call(["ip", "link", "add", name, "type", "veth", "peer", "name", other])
    try:
        for dev in (name, other):
            sp.check_call(["ip", "link", "set", dev, "addrgenmode", "none"])
            sp.check_call(["ip", "link", "set", dev, "up"])
        yield
    finally:
        sp.check_call(["ip", "link", "del", name])


def reset():
    name = "reset" + secrets.token_hex(3)
    with temporary_link(name):
        sp.check_call(["ip", "address", "add", "198.18.153.1/30", "dev", name, "noprefixroute"])
        # A single unresolved neighbour triggers ARP on this disposable pair only.
        sp.run(["ping", "-I", name, "-c1", "-W1", "198.18.153.2"], stdout=sp.DEVNULL, check=False)
        first = sample(name, virtual=True)
        assert first["counters"]["tx_packets"] > 0
    with temporary_link(name):
        last = sample(name, virtual=True)
        assert last["counters"]["tx_packets"] == 0
        assert difference(first, last) == {"break": "link-generation"}
    print("PASS counter restart with a new interface index")


if __name__ == "__main__":
    guard()
    for role in LINKS:
        for direction in ("idle", "incoming", "both"):
            trial(role, direction)
    known_loss()
    reset()
    print("PASS delivery on both links, isolated loss and reset")
