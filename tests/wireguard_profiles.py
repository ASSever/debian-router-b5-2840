"""Read-only installed CLI corpus. --generations also writes in a disposable KVM."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import time

AGENT = "/opt/debian-router-b5-2840/current/router-agent"
ROOT = Path("/var/lib/debian-router-agent/vpn-client")
LAN = dict(ipv4="192.0.2.100", mac="02:00:00:00:01:02", mode="kill")
DUAL = dict(LAN, ipv6="2001:db8:64:1::100")


def generate(public=False):
    # OpenSSL raw X25519 bytes are the final 32 bytes of these DER structures.
    raw = sp.check_output(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"])
    assert len(raw) == 48 and raw.startswith(bytes.fromhex("302e020100300506032b656e04220420"))
    if public:
        raw = sp.check_output(["openssl", "pkey", "-inform", "DER", "-pubout",
                               "-outform", "DER"], input=raw)
        assert len(raw) == 44 and raw.startswith(bytes.fromhex("302a300506032b656e032100"))
    return base64.b64encode(raw[-32:]).decode()


def fingerprint():
    files = []
    for path in [ROOT, *sorted(ROOT.glob("*"))]:
        if not os.path.lexists(path):
            continue
        st = path.lstat()
        content = (os.readlink(path) if path.is_symlink() else
                   hashlib.sha256(path.read_bytes()).digest() if path.is_file() else None)
        files.append((st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, content))
    state = [sp.check_output(["ip", family, "rule"]) for family in ("-4", "-6")]
    return files, state, Path("/sys/class/net/b5wgc").exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generations", action="store_true")
    write = parser.parse_args().generations
    if not __debug__ or os.geteuid() != 0:
        raise SystemExit("Require root and assertions")
    if write and (socket.gethostname() != "b5-step96" or
                  sp.check_output(["systemd-detect-virt"]).strip() != b"kvm" or
                  os.path.lexists(ROOT) or Path("/sys/class/net/b5wgc").exists()):
        raise SystemExit("Disposable empty KVM only")
    private, public = generate(), generate(True)
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    start = int(time.time())
    hidden = [key.encode() for key in (private, public, psk)]

    def call(action, *, error=None, **fields):
        data = json.dumps(dict(action="client-"+action, **fields)).encode()
        proc = sp.run([AGENT, "vpn"], input=data, capture_output=True, timeout=16)
        assert not any(key in proc.stdout + proc.stderr for key in hidden)
        if error:
            assert proc.returncode and not proc.stdout and error.encode() in proc.stderr, error
            return
        assert proc.returncode == 0 and not proc.stderr, action
        return json.loads(proc.stdout)

    text = (f"[Interface]\nAddress = 10.77.0.2/32\nPrivateKey = {private}\n"
            f"[Peer]\nPublicKey = {public}\nEndpoint = 198.51.100.1:51828\nAllowedIPs = 0.0.0.0/0")
    legacy = (text.replace("/32", "/32, fd77::2/128\nDNS = 10.77.0.1")
              + ", ::/0\nPersistentKeepalive = 25")
    keyed = text + "\nPresharedKey = " + psk
    before = fingerprint()
    old = call("check", config=legacy, selection=DUAL)
    assert old["runtime_format"] and old["profile"]["tunnel6"] == "fd77::2"
    assert call("check", config=legacy)["profile"]["tunnel4"] == "10.77.0.2"
    for cfg in text, keyed:
        view = call("check", config=cfg, selection=LAN)
        profile = view["profile"]
        assert view["runtime_format"] and view["resolver_required"]
        assert view["preshared_key_set"] == (cfg == keyed)
        assert not profile["dns"] and not profile["keepalive"] and not profile["tunnel6"]
        assert profile["allowed_ips"] == "0.0.0.0/0" and not profile["selected"]["ipv6"]
    for raw, reason in [
        (text.replace("/32", "/24"), "line 2 Address invalid"),
        (text + "\n[Peer]", "line 8 [Peer] unexpected_section"),
        (text + "\nPostUp = " + private, "line 8 PostUp unsupported"),
        (text + "\nPublicKey = " + public, "line 8 PublicKey duplicate"),
        (text + ", ::/0", "line 7 AllowedIPs invalid"),
    ]:
        call("check", config=raw, selection=LAN, error=reason)
    assert before == fingerprint()
    print("PASS read-only legacy, IPv4, PSK, five rejections, files, rules and interface")
    if write:
        initial = call("status")
        assert initial["revision"] == "initial" and not initial["active"] and not initial["stale"]
        try:
            for cfg in text, keyed:
                got = call("import", config=cfg, selection=LAN, revision="initial")
                rev = got["revision"]
                assert not got["active"] and not got["stale"] and got == call("status")
                assert got["profile"] == call("check", config=cfg, selection=LAN)["profile"]
                current = ROOT / rev
                assert current.stat().st_mode & 0o777 == 0o600 and current.stat().st_uid == 0
                assert ROOT.stat().st_mode & 0o777 == 0o700
                assert json.loads(current.read_bytes())["Config"] == cfg
                saved = fingerprint()
                call("enable", revision=rev, error="invalid_vpn_request")
                call("import", config=text, selection=LAN, revision="initial", error="vpn_conflict")
                if cfg == keyed:
                    call("import", config=text, selection=LAN, revision=rev, error="vpn_conflict")
                assert fingerprint() == saved and call("status") == got
                assert call("rollback", revision=rev) == initial
            original = call("import", config=legacy, selection=DUAL, revision="initial")
            updated = call("import", config=keyed, selection=LAN, revision=original["revision"])
            assert updated["revision"] != original["revision"] and not updated["active"]
            call("import", config=legacy, selection=DUAL, revision=updated["revision"], error="vpn_conflict")
            assert call("rollback", revision=updated["revision"]) == original
            assert call("rollback", revision=original["revision"]) == initial
            print("PASS disabled generations, PSK addition, revisions, mode, exact config and rollback")
        finally:
            assert not Path("/sys/class/net/b5wgc").exists()
            if ROOT.exists():
                assert not ROOT.is_symlink() and ROOT.stat().st_uid == 0
                ROOT.rename(Path("/root")/("profile-corpus-"+secrets.token_hex(8)))
        assert before == fingerprint()
    logs = sp.check_output(["journalctl", "--since=@"+str(start), "--no-pager", "-o", "cat",
                            "-u", "debian-router-agent", "-u", "debian-router-api"])
    assert not any(key in logs for key in hidden)
    print("PASS no fixture keys in outputs or application journal")


if __name__ == "__main__":
    main()
