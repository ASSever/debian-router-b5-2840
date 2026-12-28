"""On an isolated stage67 KVM, verify export, current owners, and matching effects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3

import clean_restore_vm as clean
import operation_vm as op
import portability_matrix as matrix
from operation_vm import linked, x

STATE = clean.pre.STATE
SCHEDULE = STATE / "archive-schedule.json"
STAMP = x.PRIVATE / "matrix-target.json"


def owner_state():
    result = {}
    paths = (SCHEDULE, clean.DDNS, linked.STATE / "network-transaction.json",
             op.JOURNAL / "decisions", x.ACTIVE, x.LAN, x.WAN)
    for path in paths:
        assert not path.is_symlink()
        if path.exists():
            st = path.stat()
            result[path.name] = [st.st_uid, st.st_gid, st.st_mode & 0o7777,
                                 hashlib.sha256(path.read_bytes()).hexdigest()]
    # Ignore counters, sessions, observations and SQLite page churn.
    db = STATE / "router.db"
    st = db.stat()
    assert st.st_mode & 0o777 == 0o600 and st.st_uid == STATE.stat().st_uid
    result["database"] = [st.st_uid, st.st_gid, st.st_mode & 0o777]
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        for label, sql in (
            ("devices", "SELECT zone,mac,name,comment,offline_after_minutes,revision FROM device_profiles "
                        "WHERE revision>0 ORDER BY zone,mac"),
            ("policy", "SELECT key,value FROM settings WHERE key IN "
                       "('desired.config','admin.session_policy') ORDER BY key"),
            ("desired", "SELECT * FROM desired_revisions ORDER BY revision"),
        ):
            rows = conn.execute(sql).fetchall()
            result[label] = hashlib.sha256(repr(rows).encode()).hexdigest()
    result["network"] = linked.original()
    return result


def probe(client, expected):
    before = owner_state()
    for _ in range(2):
        pair = op.request(client, "export?format=pair", headers={"X-Router-Export": "1"})[1]
        assert set(pair) == {"json", "yaml"}
        matrix.pair_check(x.CURRENT / "router-api", pair, expected)
        receipt = None
        for kind in ("json", "yaml"):
            match = {"If-Match": '"' + receipt + '"'} if receipt else {}
            headers, raw = client("POST", op.PREFIX + "compare", pair[kind].encode(),
                                  "application/" + kind, headers=match)
            plan = json.loads(raw)
            assert not plan["rows"] and plan["deletions"] == 0
            assert receipt in (None, plan["receipt"]) and headers["ETag"] == '"' + plan["receipt"] + '"'
            receipt = plan["receipt"]
    assert before == owner_state()
    print("PASS JSON to YAML and back, two empty previews, stable owners and revisions")
    return before


def target(client, mode):
    docs, data = clean.inputs()
    ports = json.loads(docs["ports"])
    expected = clean.normalized(json.loads(clean.pre.protected(clean.D / "expected")), ports["lan"])
    clean.verify_target(client, docs, data)
    actual = probe(client, expected)
    for path in (SCHEDULE, clean.DDNS):
        assert actual[path.name][:3] == [path.parent.stat().st_uid, path.parent.stat().st_gid, 0o600]
    if mode == "record":
        with STAMP.open("x") as f:
            json.dump(dict(boot=linked.BOOT.read_text(), owners=actual), f)
    else:
        recorded = json.loads(clean.pre.protected(STAMP))
        assert recorded["boot"] != linked.BOOT.read_text()
        changed = sorted(name for name in actual.keys() | recorded["owners"].keys()
                         if actual.get(name) != recorded["owners"].get(name))
        if changed:
            raise ValueError("unexpected owner drift: " + ", ".join(changed))
        STAMP.unlink()
        print("PASS same stored configuration, rights and revisions after boot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=("local", "record", "after"))
    args = parser.parse_args()
    assert os.geteuid() == 0 and x.run("systemd-detect-virt") == b"kvm"
    assert x.run("hostname") == b"b5-step96"
    assert (x.CURRENT / "VERSION").read_text().strip() == args.version
    os.umask(0o077)
    x.ORIGINAL_ACCESS = x.mixed_groups()
    client = x.session(x.PRIVATE)
    try:
        if args.mode == "local":
            probe(client, op.exported(client))
            x.check_access()
        else:
            target(client, args.mode)
    finally:
        op.logout(client)


if __name__ == "__main__":
    main()
