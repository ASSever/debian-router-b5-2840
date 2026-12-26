#!/usr/bin/python3
"""Protect local management sockets independently of forwarding and NAT."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent
TABLE = "debian_router_management"
MARKER = 'comment "debian-router management v1"'
PORTS = {22, 80, 443, 8080, 8081, 8443}
NFT = "/usr/sbin/nft"


def run(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, text=True,
                          timeout=10, check=True).stdout


def roles():
    # Use the same validated snapshot as the running agent. An installed
    # snapshot must never fall back to the legacy names when missing.
    snapshot = ROOT / "roles.json"
    if not snapshot.is_file() or snapshot.is_symlink():
        raise ValueError("missing role snapshot")
    # udev can still be assigning the final Ethernet names during early boot.
    # The agent's installed "roles" command validates the file and all devices.
    for attempt in range(41):
        try:
            names = json.loads(run(ROOT / "router-agent", "roles"))
            break
        except subprocess.CalledProcessError:
            if attempt == 40:
                raise
            time.sleep(0.25)
    if "br-router-lan" in names.values():
        raise ValueError("reserved bridge name")
    return names


def ssh_ports(config):
    ports = set()
    for line in config.splitlines():
        key, _, value = line.partition(" ")
        if key in ("port", "listenaddress"):
            port = int(value.rsplit(":", 1)[-1])
            if not 1 <= port <= 65535:
                raise ValueError("invalid SSH port")
            ports.add(port)
    if not ports:
        raise ValueError("no SSH ports")
    return ports


def listener_ports(sockets):
    ports = set()
    for line in sockets.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and any(f'("{name}",' in fields[5] for name in ("sshd", "router-api")):
            ports.add(int(fields[3].rsplit(":", 1)[-1]))
    return ports


def policy(names, ports):
    # A return here still lets the administrator's other base chains decide.
    trusted = ["lo", names["management"], names["lan"], "br-router-lan"]
    lines = [f"table inet {TABLE} {{", MARKER, "chain input {",
             "type filter hook input priority -15; policy accept;"]
    lines.extend(f'iifname "{name}" return' for name in trusted)
    lines.append("ct direction reply ct state established return")
    lines.extend(f"tcp dport {port} drop" for port in sorted(PORTS | ports))
    return "\n".join([*lines, "}", "}", ""])


def current():
    if f"table inet {TABLE}" not in run(NFT, "list", "tables").splitlines():
        return ""
    rules = run(NFT, "-sy", "list", "table", "inet", TABLE)
    if [line.strip() for line in rules.splitlines()][1:2] != [MARKER]:
        raise ValueError("table owned by another administrator")
    return rules


def enforce(expected, verify_only):
    live = current()
    if live.split() != expected.split() and not verify_only:
        # A concurrent creation must fail instead of overwriting a foreign table.
        batch = f"delete table inet {TABLE}\n" if live else ""
        batch += f"create table inet {TABLE} {{ {MARKER}; }}\n" + expected
        run(NFT, "-c", "-f", "-", data=batch)
        run(NFT, "-f", "-", data=batch)
        live = current()
    if live.split() != expected.split():
        raise RuntimeError("management rules not loaded")


def main(action):
    if action not in ("apply", "verify", "remove") or os.geteuid() != 0:
        raise ValueError("expected root and apply, verify or remove")
    lock = os.open("/run/lock/debian-router-management.lock",
                   os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    names = roles()
    if action == "remove":
        if (Path("/sys/class/net") / names["wan"] / "carrier").read_text().strip() != "0":
            raise RuntimeError("disconnect WAN before removal")
        if current():
            run(NFT, "delete", "table", "inet", TABLE)
        return
    ports = listener_ports(run("/usr/bin/ss", "-H", "-ltnp"))
    if Path("/usr/sbin/sshd").exists():
        ports.update(ssh_ports(run("/usr/sbin/sshd", "-G")))
    enforce(policy(names, ports), action == "verify")
    print("Management guard verified at monotonic_ns", time.monotonic_ns())


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception as error:
        print("Management guard failed. Check roles, SSH configuration and nftables.",
              type(error).__name__, file=sys.stderr)
        sys.exit(1)
