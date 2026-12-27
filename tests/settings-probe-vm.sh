#!/bin/bash
# Test only the aggregate reader in an isolated Debian VM.
set -euo pipefail
test "$(id -u)" = 0
test "$(systemd-detect-virt --vm)" = kvm
umask 077
source_db=/var/lib/debian-router-b5-2840/router.db
probe=$(realpath "$(dirname "$0")/settings_probe.py")
work=$(mktemp -d /run/b5-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
python3 - "$source_db" <<'PY'
from pathlib import Path
import secrets, sqlite3, sys

# Use only the schema of the installed version. No source records are copied.
src = sqlite3.connect(Path(sys.argv[1]).resolve(strict=True).as_uri() + '?mode=ro', uri=True)
db = sqlite3.connect('empty.db')
for (sql,) in src.execute("SELECT sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
    db.execute(sql)
src.close()
with sqlite3.connect('full.db') as target:
    db.backup(target)
    target.execute("INSERT INTO settings VALUES ('admin.session_policy', '{}')")
    target.execute("INSERT INTO settings VALUES ('admin.password_hash', ?)", (secrets.token_hex(),))
    target.execute("INSERT INTO device_profiles(zone, mac, name) VALUES ('lab','02:00:00:00:01:02','lab-only')")
    target.execute("INSERT INTO desired_revisions VALUES(3,0,'{}',zeroblob(32))")
    assert target.execute("PRAGMA integrity_check").fetchone() == ("ok",)
Path('protected').mkdir(mode=0o700)
Path('protected/fixture').write_bytes(secrets.token_bytes(32))
Path('conflict.db').write_bytes(b"not a database")
PY
evidence() {
    sha256sum ./*.db protected/fixture
    stat -c '%u %g %a %s %y %z' ./*.db protected protected/fixture
}
probe_db() {
    # Bind in the transient unit only. No replacement of the actual router DB.
    systemd-run --quiet --collect --wait --pipe --property=ProtectSystem=strict \
        --property=NoNewPrivileges=yes --property=LimitCORE=0 \
        --property="BindReadOnlyPaths=$work/$1.db:$(realpath "$source_db")" \
        /usr/bin/python3 -I -B "$probe"
}
evidence > control
for name in empty full conflict; do
    for repeat in 1 2; do
        status=0
        probe_db "$name" > "$name.$repeat" || status=$?
        if [[ "$name" == conflict ]]; then test "$status" = 1; else test "$status" = 0; fi
    done
    cmp "$name.1" "$name.2"
    if probe_db "$name" >/dev/full 2>/dev/null; then exit 1; fi
    evidence | cmp - control
done
python3 - <<'PY'
import json
from pathlib import Path

empty, full, conflict = (json.loads(Path(n + ".1").read_text()) for n in ("empty", "full", "conflict"))
assert empty["counts"]["device_profiles"] == 0 and "device_profiles" in empty["absent"]
assert full["counts"]["device_profiles"] == full["counts"]["interface_settings"] == 1
assert full["counts"]["desired_revision"] == 3
assert conflict["unavailable"] == ["database"] and "device_profiles" not in conflict["counts"]
for report in (empty, full):
    assert not report["unavailable"] and report["services"]["disabled"] > 0
    assert "credentials" in report["excluded"] and "lab-only" not in json.dumps(report)
print("PASS empty, populated, conflict, unavailable, disabled, excluded, repeat and unchanged files")
PY
