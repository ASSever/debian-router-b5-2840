"""Cross-check the V2 coverage register against this checkout. No router access."""

import argparse
import json
from pathlib import Path
import re

from config_inventory import ROOT, read_registry

CATALOG = ROOT / "docs/settings-coverage.json"


def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


def sources(root):
    for path in sorted((root / "backend").rglob("*.go")):
        if not path.name.endswith("_test.go"):
            yield path.parent.name, path.read_text(encoding="utf-8")


def routes(source):
    """Expand the router's literal, named-constant and action-loop patterns."""
    constants = dict(re.findall(r'const\s+(\w+)\s*=\s*"(/api/[^"]+)"', source))
    calls = re.compile(r'\b\w+\.Handle(?:Func)?\s*\(')
    for match in calls.finditer(source):
        line = source[match.end():].splitlines()[0]
        if line == '"/", handler)':  # Dashboard delegates the remaining routes to the API mux.
            continue
        if line.startswith(('"GET ', '"HEAD ')):
            continue
        found = re.fullmatch(r'"(POST|PUT|PATCH|DELETE) ([^"]*)"(?:\s*\+\s*(\w+))?,\s*(.+)\)', line)
        if not found:
            raise ValueError(f"unclassified HTTP registration: {line[:80]}")
        method, path, variable, handler = found.groups()
        if variable == "action":
            loop = source[:match.start()].rstrip().splitlines()[-1]
            if not re.fullmatch(r'\s*for _, action := range \[\]string\{[^}]+\} \{', loop):
                raise ValueError(f"unknown action set: {path}")
            suffixes = re.findall(r'"([\w-]+)"', loop)
        elif variable:
            suffixes = [constants[variable]]
        else:
            suffixes = [""]
        for suffix in suffixes:
            yield f"{method} {path}{suffix}", handler


def commands(source):
    # The agent dispatches by a switch, early guards and three prefixed workers.
    names = set(re.findall(r'(?:\bOperation\s*[:=!]={0,1}|\bop\s*!=)\s*"([a-z][\w-]*[a-z])"', source))
    for block in re.findall(r'(?ms)^\s*switch (?:\w+\.Operation|operation|op) \{(.*?)^\t\}', source):
        for clause in re.findall(r'(?m)^\tcase ([^:]+):', block):
            names.update(re.findall(r'"([a-z][\w-]*)"', clause))
    return names


def struct_fields(pkg, source):
    for name, body in re.findall(r'(?ms)^type (\w+) struct \{(.*?)^\}', source):
        fields = re.findall(r'json:"([^",]+)', body)
        if fields:
            yield f"{pkg}.{name}", sorted(set(fields) - {"-"})


def writers(pkg, source):
    """Identify functions using persistent write primitives, including shared helpers."""
    functions = re.compile(r'(?m)^func (?:\(([^()]*)\) )?(\w+).*?\{(?s:.*?)(?=^\})')
    writes = re.compile(
        r'\b(?:os\.(?:Rename|WriteFile|Remove(?:All)?|Symlink|Mkdir(?:All)?|Create(?:Temp)?|'
        r'Chmod|Chown|Link|Truncate|OpenFile)|\w+\.root\.(?:Rename|Remove|OpenFile)|'
        r'\w+\.Chown|managed\.Save|writeAtomicFile|writeJSONFile|'
        r'removeRegularFile|WriteRestoreFile|WriteOwnedFile|\w+\.(?:Exec|ExecContext))\('
    )
    for match in functions.finditer(source):
        if writes.search(match[0]):
            receiver = match[1].split()[-1].lstrip("*") + "." if match[1] else ""
            yield f"{pkg}.{receiver}{match[2]}"

RESOURCE_KINDS = ("http", "agent", "cli", "writer", "table", "unit", "file")


def discover(root=ROOT):
    code = list(sources(root))
    api = "\n".join(s for pkg, s in code if pkg == "router-api")
    agent = "\n".join(s for pkg, s in code if pkg == "privilegedagent")
    all_go = "\n".join(s for _, s in code)
    registered = unique_pairs(routes(api))
    tables = set(re.findall(r'(?i)CREATE TABLE (?:IF NOT EXISTS )?(\w+)\s*\(', all_go))
    columns = {}
    for table, definition in re.findall(
        r'(?is)CREATE TABLE (?:IF NOT EXISTS )?(\w+)\s*\((.*?)(?:\)\s*(?:;|`|"|WITHOUT))', all_go
    ):
        columns[table] = re.findall(r'(?i)(\w+)\s+(?:INTEGER|TEXT|BLOB|REAL|NUMERIC)\b', definition)
    fields = dict(pair for pkg, src in code for pair in struct_fields(pkg, src))
    resources = read_registry((root / "docs/config-inventory.md").read_text(encoding="utf-8"))
    installs = (root / "install.sh").read_text(encoding="utf-8")
    units = set(re.findall(r'\bdebian-router-[a-z0-9-]+\.(?:service|timer|socket)\b', all_go + installs))
    units.update(re.findall(r'\{"[^"]+", "([^"]+\.service)"', agent))
    units.update(name for kind, name in resources if kind == "unit")
    files = {r.identifier for r in resources.values()
             if r.kind in {"file", "link"} and r.policy != "external"}
    paths = re.search(r'var backupPaths = \[\]string\{([^}]+)\}', agent)
    if not paths:
        raise ValueError("backupPaths not found")
    files.update("/" + p for p in re.findall(r'"([^"]+)"', paths[1]))
    files.update(re.findall(
        r'"(/(?:etc|var/lib|run)/(?:debian-router|systemd/network)[\w./-]+\.(?:network|netdev|conf|nft|json|db|hosts))"',
        all_go + installs,
    ))
    if '"ifup@" + r.Management + ".service"' in agent:
        units.add("ifup@<management>.service")
    cli = (root / "backend/cmd/router-agent/main.go").read_text(encoding="utf-8")
    # Ignore only this HTTP header. A standalone file literal with the
    # same name still requires an owner in the inventory.
    file_literals = re.sub(r'`attachment; filename="router-configuration(?:-pair)?\.json"`', '', all_go)
    filenames = set(re.findall(
        r'"([\w.-]+\.(?:network|netdev|conf|nft|json|db|hosts))"', file_literals
    ))
    # Members of an archive, virtual DB and response names never become managed files.
    filenames -= {"format.json", "snapshot.db", "router-audit.json", "router-failure-report.json"}
    return dict(filenames=filenames, http=registered, agent=commands(agent), table=tables, columns=columns, unit=units, file=files,
                cli=(set(re.findall(r'arguments\[0\] [!=]= "([^"]+)"', cli))
                     | {"router-api " + name for name in re.findall(r'os\.Args\[1\] == "([\w-]+)"', api)}),
                writer={name for pkg, src in code for name in writers(pkg, src)}, types=fields)


def load(path=CATALOG):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


# These are source identifiers, not public transfer-format names.
LOCAL_ONLY = {
    "revision", "legacy_revision", "last_refresh", "next_refresh", "report", "failure",
    "failures", "ticket", "last_success", "last_seen", "first_seen", "confirmed",
    "expected_zone", "if_match", "observed_address", "previous_address", "previous_mac",
    "action", "psk_action", "confirm_secret", "keep_password", "internal", "ready", "test",
    "wan_device_id", "lan_device_id", "device_id", "ca_file", "expires_at", "token_hash",
    "boot", "interfaces", "zone_revision", "baseline", "admin.password_hash", "admin.must_change", "admin.session.*", "created_at", "digest",
}
SENSITIVE = re.compile(r'password|token|credential|private_key|preshared_key|secret|url|ticket|session|recipient')


def field_table(row):
    """Expand group defaults. Exact source type + wire key disambiguate repeated names."""
    fields = [("", key) for key in row["fields"]]
    for model, names in row.get("types", {}).items():
        fields.extend((model, name) for name in names)
    for table, names in row.get("columns", {}).items():
        fields.extend(("sqlite." + table, name) for name in names)
    for model, key in fields:
        spec = {name: row[name] for name in (
            "owner", "desired", "applied", "observed", "dependency", "portability",
            "editable", "privacy", "read", "write", "undo", "migration", "positive", "negative",
        )}
        spec["id"] = ".".join(filter(None, (row["id"], model, key)))
        if SENSITIVE.search(key):
            spec.update(privacy="restricted", editable=False)
            if spec["portability"] == "map":
                spec["portability"] = "protected"
        if key in LOCAL_ONLY or model in {"sqlite.sessions", "authsession.Change", "router-api.vpnReceipt"} or (
                model == "vpn.Request" and key in {"confirm_direct", "resolver"}):
            spec.update(portability="excluded", editable=False)
        if model in {"vpn.bootPolicy", "vpn.startupPolicy", "network.managedGrant", "privilegedagent.zapBinding"}:
            spec.update(portability="local", editable=False)
        if not spec["editable"]:
            spec["write"] = "no direct import"
        yield spec


def validate(catalog, actual):
    ids, owners = set(), {}
    for row in catalog:
        key = row["id"]
        if not re.fullmatch(r'[a-z][a-z0-9.-]+', key) or key in ids:
            raise ValueError(f"duplicate or invalid id: {key}")
        ids.add(key)
        for attribute in ("owner", "desired", "applied", "observed", "read", "write",
                          "undo", "migration", "dependency", "portability", "privacy",
                          "excluded", "positive", "negative", "fields"):
            if not row.get(attribute):
                raise ValueError(f"{key}: missing {attribute}")
        for kind in RESOURCE_KINDS:
            for resource in row.get(kind, []):
                if (kind, resource) in owners:
                    raise ValueError(f"duplicate {kind}: {resource}")
                owners[kind, resource] = key
        for model, names in row.get("types", {}).items():
            if names != actual["types"].get(model):
                raise ValueError(f"{key}: field drift in {model}")
        if (type(row.get("editable")) is not bool or
                row["portability"] not in {"map", "protected", "local", "excluded"} or
                row["privacy"] not in {"restricted", "private"}):
            raise ValueError(f"{key}: invalid field policy")
        if set(row.get("columns", {})) != set(row.get("table", [])):
            raise ValueError(f"{key}: missing SQL columns")
        for table, names in row.get("columns", {}).items():
            if not names or names != actual["columns"].get(table):
                raise ValueError(f"{key}: column drift in {table}")
        for field in field_table(row):
            name = field["id"]
            if name in ids:
                raise ValueError(f"duplicate field id: {name}")
            ids.add(name)
        for route, handler in row.get("http", {}).items():
            if actual["http"].get(route) != handler:
                raise ValueError(f"{key}: handler drift: {route}")
    for kind in RESOURCE_KINDS:
        covered = {item for k, item in owners if k == kind}
        missing = set(actual[kind]) - covered
        if missing:
            raise ValueError(f"unowned {kind}: {sorted(missing)}")
        stale = covered - set(actual[kind])
        if kind != "file" and stale:
            raise ValueError(f"unknown {kind}: {sorted(stale)}")
    filenames = {Path(path).name for kind, path in owners if kind == "file"}
    if actual["filenames"] - filenames:
        raise ValueError(f"unowned filename: {sorted(actual['filenames'] - filenames)}")
    return owners


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit the expanded field table")
    args = parser.parse_args()
    rows = load()
    owners = validate(rows, discover())
    if args.json:
        print(json.dumps([field for row in rows for field in field_table(row)], ensure_ascii=False, indent=2))
    else:
        print(len(rows), "groups,", len(owners), "resources,",
              sum(1 for row in rows for _ in field_table(row)), "fields")
