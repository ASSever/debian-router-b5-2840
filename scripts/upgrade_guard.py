#!/usr/bin/python3
"""Root-only upgrade journal. No input from HTTP, the agent or shell commands."""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path("/var/lib/debian-router-upgrade")
PENDING = ROOT / "pending"
PREFIX = Path("/opt/debian-router-b5-2840")
STATE = Path("/var/lib/private/debian-router-b5-2840")
DB = STATE / "router.db"
UNITS = Path("/etc/systemd/system")
WANTS = UNITS / "multi-user.target.wants"
LOCK = Path("/run/lock/debian-router-install.lock")
PERMIT = Path("/run/debian-router-upgrading")
BOOT = "debian-router-upgrade-boot.service"
WATCH = "debian-router-upgrade-watch"
MANAGEMENT = UNITS / "debian-router-management.service"
NETWORK_GATE = UNITS / "systemd-networkd.service.requires" / MANAGEMENT.name
PROTECTION = "management_guard.py"
SERVICES = tuple("debian-router-" + name + ".service" for name in (
    "agent", "api", "monitor", "metrics", "sing-box", "zapret", "pppoe",
    "failover", "recovery", "ddns", "mqtt"))
AGENT, API = SERVICES[:2]
LINKS = ("agent-current", "current")
SCHEMA = 4


def require(ok):
    if not ok:
        raise RuntimeError("upgrade invariant failed")


def call(*args, check=True):
    return subprocess.run(args, check=check, timeout=100, capture_output=True, text=True)


def ctl(*args, check=True):
    return call("/usr/bin/systemctl", *args, check=check)


def active(unit):
    return ctl("is-active", "--quiet", unit, check=False).returncode == 0


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode=0o600, owner=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            if owner:
                os.fchown(out.fileno(), *owner)
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    sync_dir(path.parent)


def link(path, target):
    temp = path.with_name(path.name + ".upgrade-new")
    if temp.is_symlink():
        temp.unlink()
    temp.symlink_to(target)
    os.replace(temp, path)
    sync_dir(path.parent)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def schema(db):
    require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    versions = [row[0] for row in db.execute("SELECT version FROM schema_migrations ORDER BY version")]
    require(versions and versions == list(range(1, len(versions) + 1)) and versions[-1] <= SCHEMA)
    return versions[-1]


def inspect(path):
    require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_nlink == 1)
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return schema(db)
    finally:
        db.close()


def phase(value):
    write(PENDING / "phase", value.encode())
    print("Upgrade phase:", value, flush=True)


def validate_release(directory):
    require(directory.parent == PREFIX / "releases" and directory.resolve() == directory)
    version = directory / "VERSION"
    require(stat.S_ISREG(version.lstat().st_mode) and version.stat().st_mode & 0o004)
    require(version.read_text().strip() == directory.name)
    for name in ("router-api", "router-agent"):
        path = directory / name
        require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022)


def management_unit(directory):
    return f"""[Unit]
Description=Protect local Debian Router management before WAN
DefaultDependencies=no
After=local-fs.target nftables.service {BOOT}
Before=network-pre.target systemd-networkd.service debian-router-pppoe.service
Wants=network-pre.target
RequiresMountsFor={directory}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {directory}/{PROTECTION} apply
TimeoutStartSec=45
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/run/lock
""".encode()


def protected_release():
    require(not NETWORK_GATE.parent.is_symlink() and not MANAGEMENT.is_symlink())
    if NETWORK_GATE.is_symlink():
        require(NETWORK_GATE.readlink() == MANAGEMENT)
    else:
        require(not NETWORK_GATE.exists())
    if not MANAGEMENT.exists():
        require(not NETWORK_GATE.is_symlink())
        return None
    require(stat.S_ISREG(MANAGEMENT.lstat().st_mode))
    start, = [line for line in MANAGEMENT.read_text().splitlines() if line.startswith("ExecStart=")]
    directory = Path(start.split()[2]).parent
    validate_release(directory)
    require(MANAGEMENT.read_bytes() == management_unit(directory))
    return directory


def protection(directory, action):
    guard = directory / PROTECTION
    info = guard.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    call("/usr/bin/python3", "-I", guard, action)


def protect(directory, boot=False):
    validate_release(directory)
    protected_release()  # Never take over an administrator's file or dependency.
    if not boot:
        call(directory / "router-agent", "roles")
    protection(directory, "apply")
    NETWORK_GATE.parent.mkdir(mode=0o755, exist_ok=True)
    write(MANAGEMENT, management_unit(directory), 0o644)
    link(NETWORK_GATE, MANAGEMENT)
    ctl("daemon-reload")
    if not boot:
        call("systemd-analyze", "verify", MANAGEMENT)
        ctl("start", MANAGEMENT.name)
    verify_protection(directory)


def verify_protection(directory):
    require(protected_release() == directory and NETWORK_GATE.is_symlink())
    for relation in ("Requires", "After"):
        require(MANAGEMENT.name in ctl("show", "-P", relation, "systemd-networkd.service").stdout.split())
    protection(directory, "verify")


def detach_protection():
    directory = protected_release()
    if directory:
        protection(directory, "remove")  # Refuses while the uplink is connected.
        NETWORK_GATE.unlink(missing_ok=True)
        MANAGEMENT.unlink()
        ctl("daemon-reload")


def ready(directory):
    validate_release(directory)
    for name in LINKS:
        require((PREFIX / name).readlink() == directory)
    for unit, name in ((AGENT, "router-agent"), (API, "router-api")):
        pid = int(ctl("show", "-P", "MainPID", unit).stdout)
        require(pid > 1 and Path(f"/proc/{pid}/exe").readlink() == directory / name)
    require(inspect(DB) == SCHEMA)
    if (directory / PROTECTION).exists():
        verify_protection(directory)
    response = call("setpriv", "--regid=debian-router-agent", "--clear-groups",
                    directory / "router-agent", "request", "system-info")
    require(json.loads(response.stdout)["system"]["agent_version"] == directory.name)
    tls = ssl.create_default_context(cafile=str(STATE / "tls/server.crt"))
    conn = http.client.HTTPSConnection("127.0.0.1", 8081, context=tls, timeout=3)
    try:
        conn.request("GET", "/healthz")
        result = conn.getresponse()
        require(result.status == 200 and json.loads(result.read(4096))["status"] == "ok")
    finally:
        conn.close()


def wait_ready(directory):
    for attempt in range(20):
        try:
            ready(directory)
            return
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError, sqlite3.Error):
            if attempt == 19:
                raise
            time.sleep(1)


def dropin(unit):
    return UNITS / (unit + ".d") / "91-debian-router-upgrade.conf"


def arm_boot():
    # The /run permit disappears on reboot. No mixed pair may start if the
    # boot worker fails, even when the worker or the journal is damaged.
    boot = f"""[Unit]
Description=Restore an interrupted Debian Router upgrade before services
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target
RequiresMountsFor={ROOT} {PREFIX} {STATE}
ConditionPathExists={PENDING}
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=180
ExecStart=/usr/bin/python3 -I {ROOT}/worker.py boot
"""
    require(not (UNITS / BOOT).exists() or (UNITS / BOOT).read_bytes() == boot.encode())
    write(UNITS / BOOT, boot.encode(), 0o644)
    link(UNITS / "sysinit.target.wants" / BOOT, UNITS / BOOT)
    condition = f"[Unit]\nConditionPathExists=|!{PENDING}\nConditionPathExists=|{PERMIT}\n"
    for unit in SERVICES:
        path = dropin(unit)
        path.parent.mkdir(mode=0o755, exist_ok=True)
        require(not path.parent.is_symlink())
        require(not path.is_symlink() and (not path.exists() or path.read_bytes() == condition.encode()))
        write(path, condition.encode(), 0o644)
    # Persist the timer before any mutation. A transient systemd-run job
    # can wait for D-Bus while sysinit itself is waiting for our boot job.
    timer = UNITS / (WATCH + ".timer")
    service = UNITS / (WATCH + ".service")
    for path, body in (
        (timer, "[Timer]\nOnActiveSec=15s\nOnUnitInactiveSec=15s\nAccuracySec=1s\n"),
        (service, f"[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 -I {ROOT}/worker.py watch\n"),
    ):
        require(not path.is_symlink() and (not path.exists() or path.read_bytes() == body.encode()))
        write(path, body.encode(), 0o644)
    link(UNITS / "timers.target.wants" / timer.name, timer)
    ctl("daemon-reload")
    call("systemd-analyze", "verify", UNITS / BOOT, timer, service)


def watch():
    ctl("start", WATCH + ".timer")
    require(active(WATCH + ".timer"))


def begin(candidate):
    require(not PENDING.exists())
    old = (PREFIX / "current").readlink()
    validate_release(old)
    validate_release(candidate)
    require(old == (PREFIX / "agent-current").readlink() and active(API) and active(AGENT))
    require((Path("/var/lib/debian-router-b5-2840")).resolve() == STATE)
    require(not (STATE / "restore-pending.json").exists())
    require(not Path("/var/lib/debian-router-agent/restore-journal.json").exists())
    require(not Path("/var/lib/debian-router-agent/restore-network").exists())
    require(shutil.disk_usage(ROOT).free > DB.stat().st_size * 3 + 32 * 1024**2)
    if old == candidate:
        ready(old)
        return
    previous_guard = protected_release()
    if (old / PROTECTION).exists():
        verify_protection(old)
    arm_boot()
    work = ROOT / "preparing"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(0o700)
    require(Path("/etc/debian-router-sing-box.json").is_file())
    meta = {"old": str(old), "new": str(candidate), "units": {}, "hash": {}}
    if previous_guard:
        meta["protection"] = [str(previous_guard), digest(previous_guard / PROTECTION)]
    for unit in SERVICES:
        file = UNITS / unit
        enabled = WANTS / unit
        require(not file.is_symlink() and (not enabled.exists() or enabled.is_symlink()))
        require(not enabled.is_symlink() or enabled.resolve() == file)
        meta["units"][unit] = [file.exists(), enabled.is_symlink(), active(unit)]
        if file.exists():
            write(work / unit, file.read_bytes())
            meta["hash"][unit] = digest(work / unit)
    for name in ("router-api", "router-agent"):
        meta["hash"][name] = digest(old / name)
    write(work / "plan", json.dumps(meta).encode())
    write(work / "phase", b"prepared")
    os.sync()
    watch()
    work.rename(PENDING)
    sync_dir(ROOT)
    write(PERMIT, b"maintenance", 0o644)
    ctl("stop", API)
    require(not active(API))
    info = DB.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    saved = PENDING / "router.db"
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    copy = sqlite3.connect(saved)
    try:
        db.backup(copy)
        copy.execute("PRAGMA journal_mode=DELETE")
        meta["schema"] = schema(copy)
    finally:
        copy.close()
        db.close()
    with saved.open("rb") as src:
        os.fsync(src.fileno())
    meta["hash"]["router.db"] = digest(saved)
    meta["db_owner"] = [info.st_uid, info.st_gid]
    write(PENDING / "plan", json.dumps(meta).encode())
    phase("migrating")


def load_plan():
    data = json.loads((PENDING / "plan").read_bytes())
    old = Path(data["old"])
    validate_release(old)
    if "protection" in data:
        directory, expected = data["protection"]
        validate_release(Path(directory))
        require(digest(Path(directory) / PROTECTION) == expected)
    require(set(data["units"]) == set(SERVICES))
    for name in ("router-api", "router-agent"):
        require(digest(old / name) == data["hash"][name])
    for unit, (present, _, _) in data["units"].items():
        if present:
            require(digest(PENDING / unit) == data["hash"][unit])
    value = (PENDING / "phase").read_text()
    require(value in ("prepared", "migrating", "activating", "validating"))
    if value != "prepared":
        saved = PENDING / "router.db"
        require(digest(saved) == data["hash"]["router.db"])
        require(inspect(saved) == data["schema"])
    return data


def finish(result):
    # Rename is the commit point. Reclaim only the previous private generation.
    previous = ROOT / "previous"
    if previous.exists():
        require(previous.is_dir() and not previous.is_symlink() and (previous / "result").is_file())
        shutil.rmtree(previous)
    write(PENDING / "result", result.encode())
    os.sync()
    PENDING.rename(previous)
    sync_dir(ROOT)
    PERMIT.unlink(missing_ok=True)
    ctl("stop", "--no-block", WATCH + ".timer", check=False)
    (UNITS / "timers.target.wants" / (WATCH + ".timer")).unlink(missing_ok=True)
    for suffix in (".timer", ".service"):
        (UNITS / (WATCH + suffix)).unlink(missing_ok=True)
    for unit in SERVICES:
        dropin(unit).unlink(missing_ok=True)
    (UNITS / "sysinit.target.wants" / BOOT).unlink(missing_ok=True)
    (UNITS / BOOT).unlink(missing_ok=True)
    ctl("daemon-reload")
    print("Upgrade result:", result)


def restore_files(meta, boot):
    old = Path(meta["old"])
    for unit, (present, enabled, _) in meta["units"].items():
        file = UNITS / unit
        if present:
            write(file, (PENDING / unit).read_bytes(), 0o644)
        else:
            file.unlink(missing_ok=True)
        if enabled:
            link(WANTS / unit, file)
        else:
            (WANTS / unit).unlink(missing_ok=True)
    sync_dir(UNITS)
    sync_dir(WANTS)
    for name in LINKS:
        link(PREFIX / name, old)
    if "protection" in meta:
        protect(Path(meta["protection"][0]), boot)
    # On a first upgrade from a version without a guard, retain the independent
    # restriction until the operator explicitly detaches the WAN. Never expose
    # the previous SSH listener during recovery or while rebooting.
    if (PENDING / "phase").read_text() != "prepared":
        saved = PENDING / "router.db"
        for suffix in ("-wal", "-shm", "-journal"):
            DB.with_name(DB.name + suffix).unlink(missing_ok=True)
        write(DB, saved.read_bytes(), owner=meta["db_owner"])
        require(digest(DB) == meta["hash"]["router.db"] and inspect(DB) == meta["schema"])
    ctl("daemon-reload")


def recover(boot):
    meta = load_plan()
    stage = (PENDING / "phase").read_text()
    if boot or stage != "validating":
        if not boot:
            ctl("stop", API, AGENT)
            require(not active(API) and not active(AGENT))
        restore_files(meta, boot)
        if stage != "prepared":
            phase("validating")
    write(PERMIT, b"restoring", 0o644)
    if boot:
        # Do not synchronously start a service ordered after this boot job.
        return
    ctl("reset-failed", *SERVICES, check=False)
    for unit in SERVICES:
        present, enabled, was_active = meta["units"][unit]
        if was_active:
            # Leave unchanged, unrelated running services alone.
            pid = int(ctl("show", "-P", "MainPID", unit).stdout)
            binary = str(Path(f"/proc/{pid}/exe").readlink()) if pid and Path(f"/proc/{pid}/exe").exists() else ""
            if binary.startswith(meta["new"] + "/"):
                ctl("restart", unit)
            else:
                ctl("start", unit)
        elif active(unit):
            ctl("stop", unit)
        require(active(unit) == was_active)
        require((WANTS / unit).is_symlink() == enabled)
        if present:
            require(digest(UNITS / unit) == meta["hash"][unit])
    wait_ready(Path(meta["old"]))
    finish("restored")


def main():
    require(os.geteuid() == 0)
    os.umask(0o077)
    action = sys.argv[1]
    require(ROOT.lstat().st_uid == 0 and stat.S_ISDIR(ROOT.lstat().st_mode) and
            stat.S_IMODE(ROOT.lstat().st_mode) == 0o700)
    if action in ("watch", "boot", "recover"):
        lock = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if action == "watch":
                return
            raise
    else:
        require(os.path.samestat(os.fstat(9), LOCK.stat()))
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action == "begin":
        begin(Path(sys.argv[2]))
    elif action == "protect":
        protect(Path(sys.argv[2]))
    elif action == "detach":
        require(not PENDING.exists())
        detach_protection()
    elif action == "activation":
        if PENDING.exists():
            require(inspect(DB) == SCHEMA)
            phase("activating")
    elif action == "commit":
        candidate = Path(sys.argv[2])
        wait_ready(candidate)
        if PENDING.exists():
            require(load_plan()["new"] == str(candidate))
            finish("committed")
    elif action in ("boot", "watch", "recover", "abort"):
        if PENDING.exists():
            recover(action == "boot")
        elif action == "watch":
            ctl("stop", "--no-block", WATCH + ".timer", check=False)
    else:
        raise ValueError("unexpected operation")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never include paths, config, credentials or command output in journald.
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        print("Upgrade failed:", type(exc).__name__, "line", tb.tb_lineno, file=sys.stderr)
        if PENDING.exists():
            print("Upgrade recovery incomplete. Further changes blocked.", file=sys.stderr)
        sys.exit(7)
