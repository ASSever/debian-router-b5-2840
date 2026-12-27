"""Read aggregate evidence on an installed Debian router. No file contents or names in output."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys


def run_json(*args):
    return json.loads(subprocess.check_output(args, timeout=15, stderr=subprocess.DEVNULL))


def agent(operation, key):
    return run_json("setpriv", "--regid=debian-router-agent", "--clear-groups",
                    "/opt/debian-router-b5-2840/current/router-agent", "request", operation)[key]


def classify(installed, enabled, active, failed, state):
    if state == "missing":
        return "absent"
    if failed or not installed or state == "unavailable":
        return "unavailable"
    if active:
        return "active"
    if enabled in ("disabled", "masked", "masked-runtime"):
        return "disabled"
    return "inactive"


def database_counts(path):
    # Never select setting values, keys, user labels, addresses or credentials.
    db = sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        before = db.total_changes
        devices = db.execute("SELECT COUNT(*) FROM device_profiles").fetchone()[0]
        settings = db.execute(
            "SELECT COUNT(*) FROM settings WHERE key IN ('admin.session_policy','desired.config')"
        ).fetchone()[0]
        generations = db.execute(
            "SELECT COALESCE(MAX(revision),0) FROM desired_revisions"
        ).fetchone()[0]
        if db.total_changes != before:
            raise RuntimeError("unexpected write")
        return {"device_profiles": devices, "interface_settings": settings,
                "desired_revision": generations}
    finally:
        db.close()


def profile_counts():
    roles = agent("roles-status", "role_state")
    if roles.get("pending") or roles.get("lan_held"):
        raise ValueError("unconfirmed roles")
    interfaces = run_json("networkctl", "--json=short", "list")["Interfaces"]
    links = {item["Name"]: item for item in interfaces}
    assigned = [roles["assignment"][name] for name in ("wan", "lan", "management")]
    if len(set(assigned)) != len(assigned):
        raise ValueError("ambiguous roles")
    bound = [links[name] for name in assigned if name in links]
    active = Path("/var/lib/debian-router-agent/proxy-routing/active")
    selected = 0
    try:
        if active.is_symlink() and active.resolve(strict=True).is_dir():
            selected = 1
        elif active.exists():
            raise ValueError("unexpected generation pointer")
    except OSError as exc:
        raise ValueError("unreadable generation") from exc
    return {"selected_proxy_profiles": selected,
            "role_bindings": len(assigned), "present_links": len(bound),
            "links_with_mtu": sum(isinstance(i.get("MTU"), int) for i in bound),
            "configured_links": sum(i["AdministrativeState"] == "configured" and
                                    bool(i.get("NetworkFile")) for i in bound)}


def snapshot(db_path=Path("/var/lib/debian-router-b5-2840/router.db")):
    counts = {}
    unavailable = []
    for name, observe in (
        ("database", lambda: database_counts(db_path)),
        ("profiles", profile_counts),
    ):
        try:
            counts.update(observe())
        except (OSError, sqlite3.Error, subprocess.SubprocessError, KeyError, TypeError, ValueError):
            unavailable.append(name)
    services = {}
    try:
        registry = agent("service-registry", "registry")
        for entry in registry:
            state = classify(entry["installed"], entry["enabled"], entry["active"],
                             entry["failed"], entry["state"])
            services[state] = services.get(state, 0) + 1
        if not services or services.get("unavailable"):
            unavailable.append("services")
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        services.clear()
        unavailable.append("services")
    absent = [key for key, value in counts.items() if not value and key != "desired_revision"]
    return {"counts": counts, "services": services, "absent": sorted(absent),
            "unavailable": unavailable,
            "excluded": ["credentials", "sessions", "runtime-counters"]}


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("root required for read-only local agent access")
    result = snapshot()
    print(json.dumps(result, sort_keys=True))
    sys.exit(1 if result["unavailable"] else 0)
