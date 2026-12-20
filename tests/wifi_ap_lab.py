"""Run as root only in a dedicated Debian KVM with three idle hwsim radios."""
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

AGENT = "/opt/debian-router-b5-2840/agent-current/router-agent"
ROOT = Path("/run/debian-router-wifi-ap")
SERVICE = "debian-router-wifi-ap.service"


def run(*args, data=None, check=True, timeout=40):
    return subprocess.run(
        args, check=check, timeout=timeout, input=data, capture_output=True, text=True
    )


def ap(*args, **kwargs):
    return run(AGENT, "wifi-ap", *args, **kwargs)


def inspect():
    return json.loads(ap("inspect", "wlan0").stdout)


def client(n, *args, **kwargs):
    return run("ip", "netns", "exec", f"wifi117-{n}", *args, **kwargs)


def wait(predicate):
    for _ in range(60):
        if predicate():
            return
        time.sleep(0.25)
    raise RuntimeError("condition not met")


def station(n, folder, security, key):
    dev = f"wlan{n}"
    ns = f"wifi117-{n}"
    run("ip", "netns", "add", ns)
    try:
        run("iw", "phy", f"phy{n}", "set", "netns", "name", ns)
        client(n, "ip", "link", "set", "lo", "up")
        profile = folder / dev
        auth = "key_mgmt=SAE\n ieee80211w=2" if security == "wpa3" else "key_mgmt=WPA-PSK"
        profile.write_text(
            f'ctrl_interface={folder}/ctl{n}\nnetwork={{\n ssid="Guest117"\n {auth}\n psk="{key}"\n}}\n'
        )
        proc = subprocess.Popen(
            ["ip", "netns", "exec", ns, "wpa_supplicant", "-i", dev, "-c", str(profile)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            def connected():
                status = client(n, "wpa_cli", "-p", f"{folder}/ctl{n}", "-i", dev, "status", check=False)
                return "wpa_state=COMPLETED" in status.stdout and (
                    "key_mgmt=SAE" if security == "wpa3" else "key_mgmt=WPA2-PSK"
                ) in status.stdout

            wait(connected)
            # Debian mounts /run noexec. Only the non-secret DHCP hook needs execution.
            hook = folder / "bound"
            hook.write_text(
                '#!/bin/sh\nset -eu\n[ "$1" = bound ] || exit 0\n'
                'echo "dns=$dns gw=${router:-} ip=$ip"\n'
                'test "$dns" = 192.168.117.1 && test -z "${router:-}" && '
                'ip addr replace "$ip/24" dev "$interface"\n'
            )
            hook.chmod(0o700)
            lease = client(n, "udhcpc", "-q", "-n", "-i", dev, "-t", "5", "-T", "2", "-s", str(hook))
            info = json.loads(client(n, "ip", "-4", "-j", "addr", "show", dev).stdout)
            assert info, (lease.stdout, lease.stderr)
            address = info[0]["addr_info"][0]["local"]
            assert address.startswith("192.168.117.")
            assert not client(n, "ip", "route", "show", "default").stdout
            dns = client(n, "dig", "+short", "+tries=1", "+time=2", "@192.168.117.1", "ap.home.arpa")
            assert dns.stdout.strip() == "192.168.117.1"
            client(n, "ping", "-c1", "-W2", "192.168.117.1")
            yield address
        finally:
            proc.terminate()
            proc.wait(timeout=8)
    finally:
        client(n, "iw", "phy", f"phy{n}", "set", "netns", "1", check=False)
        run("ip", "netns", "del", ns)


def exercise(folder, security):
    from contextlib import ExitStack, contextmanager

    rev = inspect()["Revision"]
    key = secrets.token_hex(16)
    ap("start", "wlan0", rev, "Guest117", security, "1", data=key+"\n")
    try:
        assert json.loads(ap("status").stdout)["Security"] == security
        assert ROOT.stat().st_mode & 0o777 == 0o700
        assert (ROOT/"hostapd.conf").stat().st_mode & 0o777 == 0o600
        assert key not in run("ps", "-eo", "args=").stdout
        assert key not in ap("status").stdout
        run("systemctl", "restart", "debian-router-agent.service")
        assert json.loads(ap("status").stdout)["Security"] == security
        with ExitStack() as stack:
            stations = [stack.enter_context(contextmanager(station)(n, folder, security, key)) for n in (1, 2)]
            assert stations[0] != stations[1]
            for i, peer in [(1, stations[1]), (2, stations[0])]:
                assert client(i, "ping", "-c2", "-W1", peer, check=False).returncode == 1
                client(i, "ping", "-c1", "-W2", "192.168.117.1")
            print("PASS", security, "two associations, DHCP, local DNS, isolation", flush=True)
        if security == "wpa3":
            pid = int(run("systemctl", "show", "-P", "MainPID", SERVICE).stdout)
            assert pid > 1
            os.kill(pid, signal.SIGKILL)
            wait(lambda: not ROOT.exists())
        else:
            ap("stop")
    finally:
        if ROOT.exists():
            ap("stop", check=False)
    assert not ROOT.exists()
    assert key not in run("journalctl", "-b", "-u", SERVICE, "-o", "cat").stdout
    wait(lambda: inspect()["Reason"] == "")
    assert inspect()["Mode"] == "managed"
    print("PASS radio restoration, secret checks", security, flush=True)


def main():
    global AGENT
    if len(sys.argv) == 2:
        AGENT = sys.argv[1]
    assert os.geteuid() == 0 and run("systemd-detect-virt").stdout.strip() == "kvm"
    assert not ROOT.exists()
    for i in range(3):
        radio = json.loads(ap("inspect", f"wlan{i}").stdout)
        assert radio["Driver"] == "mac80211_hwsim" and radio["PHY"] == f"phy{i}" and not radio["Reason"]
    os.umask(0o077)
    before = run("ip", "-4", "route").stdout
    rev = inspect()["Revision"]
    for token, mode, ch in [(rev, "open", "1"), (rev, "wpa2", "999"), ("old", "wpa3", "1")]:
        result = ap("start", "wlan0", token, "Guest117", mode, ch, data="", check=False)
        assert result.returncode and not ROOT.exists()
    assert json.loads(ap("inspect", "lo").stdout)["Reason"] == "wireless_device_missing"
    print("PASS invalid mode, channel, revision, unsupported device", flush=True)
    with tempfile.TemporaryDirectory(dir="/var/lib") as tmp:
        for mode in ("wpa2", "wpa3"):
            exercise(Path(tmp), mode)
    # Freeze hostapd to exercise the watchdog, including a control socket timeout.
    ap("start", "wlan0", inspect()["Revision"], "Watchdog117", "wpa2", "1",
       data=secrets.token_hex(16)+"\n")
    try:
        children = run("ip", "netns", "pids", "b5-wifi-guest").stdout.split()
        host, = [int(pid) for pid in children if Path(f"/proc/{pid}/comm").read_text().strip() == "hostapd"]
        os.kill(host, signal.SIGSTOP)
        for _ in range(75):
            if not ROOT.exists():
                break
            time.sleep(1)
        assert not ROOT.exists() and not inspect()["Reason"]
        print("PASS hostapd timeout and cleanup")
    finally:
        if ROOT.exists():
            ap("stop", check=False)
    assert run("ip", "-4", "route").stdout == before
    assert ap("status").stdout.strip() == "disabled"
    print("PASS original routes and disabled state")


if __name__ == "__main__":
    main()
