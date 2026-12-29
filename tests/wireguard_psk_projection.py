"""Check an installed PSK generation and exports in the disposable release KVM."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

from portable_http_vm import session
from wireguard_client_lab import change, status, profile, ROOT
from wireguard_lab import backup_check
from wireguard_profiles import DUAL, generate, fingerprint

LAB = Path("/var/lib/stage67-private")


def main():
    if (not __debug__ or os.geteuid() or socket.gethostname() != "b5-step96"
            or sp.check_output(["systemd-detect-virt"]).strip() != b"kvm"
            or os.path.lexists(ROOT) or Path("/sys/class/net/b5wgc").exists()):
        raise SystemExit("Require empty disposable KVM")
    os.umask(0o077)
    private, public = generate(), generate(True)
    psk = sp.check_output(["wg", "genpsk"]).strip()
    hidden = [psk, private.encode()]
    start = int(time.time())
    initial = status()
    cfg = profile(private, public)
    if "--ipv4" in sys.argv[1:]:
        cfg = cfg.replace(", fd77::2/128", "").replace(", ::/0", "").replace("DNS = 10.77.0.1\n", "")
    first = change("import", config=cfg, selection=DUAL)
    rev = first["revision"]
    old = ROOT / rev
    # The writer uses the existing immutable file + atomic active link.
    # An interrupted stage or a prepared but uncommitted link is not selected.
    other = "0"*32
    partial = ROOT / other
    partial.write_bytes(b'{"Config":')
    assert status() == first
    pending = ROOT / "next-interrupted"
    pending.symlink_to(other)
    assert status() == first and os.readlink(ROOT / "active") == rev
    pending.unlink()
    partial.unlink()
    for path, perm, original in [(old, 0o644, 0o600), (ROOT, 0o755, 0o700)]:
        path.chmod(perm)
        try:
            change_status_rejected()
        finally:
            path.chmod(original)
    os.link(old, partial)
    try:
        change_status_rejected()
    finally:
        partial.unlink()
    assert first == status()
    active = change("edit", psk_action="set", preshared_key=psk.decode(), confirm_secret=True)
    assert active["preshared_key_set"] and not active["active"] and active == status()
    before = fingerprint()
    request = session(LAB)
    try:
        _, data = request("GET", "/api/vpn/status")
        assert json.loads(data)["client"] == active
        _, dashboard = request("GET", "/api/dashboard")
        _, raw = request("GET", "/api/config/export?format=pair", headers={"X-Router-Export": "1"})
        pair = json.loads(raw)
        for doc in (pair["json"], pair["yaml"]):
            assert "10.77.0.2" in doc and "wg-client" in doc
            assert not any(key in doc.encode() for key in hidden)
        assert not any(key in data + dashboard for key in hidden)
    finally:
        request("DELETE", "/api/auth/session", expected=(204,))
    backup_check(hidden)
    assert fingerprint() == before
    print("PASS PSK presence only, telemetry, JSON/YAML, backup, permissions, no read mutation")
    if "--browser" in sys.argv[1:]:
        print("Ready for browser", flush=True)
        assert input() == "done"
    assert change("rollback") == first
    assert change("rollback") == initial
    logs = sp.check_output(["journalctl", "--since=@" + str(start), "--no-pager", "-o", "cat"])
    assert not any(key in logs for key in hidden)
    assert not Path("/sys/class/net/b5wgc").exists()
    assert ROOT.stat().st_uid == 0 and not ROOT.is_symlink()
    ROOT.rename(Path("/root") / ("projection-" + str(os.getpid())))
    print("PASS interrupted generation, rollback, secrets absent from journal")


def change_status_rejected():
    from wireguard_lab import call
    call("client-status", reject=True)


if __name__ == "__main__":
    main()
