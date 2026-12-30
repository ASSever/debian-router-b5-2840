"""Cross-check owner IDs, backup capabilities and portable projections without values."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

BASE = Path(__file__).parent / "fixtures/portability-185.txt"
BASE_SHA = "e40fafbd4f3b064d276504c0f85252071a5ba84e2e6688f484f9b73fe9814af5"

# New field ID -> two distinct, executable compatibility tests. Keep the
# initial contract intact so regenerating documentation alone never suffices.
EXTENSIONS = {
    **{key: ("TestIGDPreviousPermissions", "TestIGDWithPermissions") for key in (
        "owner agent.contract.privilegedagent.Request.igd",
        "owner firewall.network.IGDPermissions.client_a",
        "owner firewall.network.IGDPermissions.client_b",
        "file sections.network.edge.igd",
        "file sections.network.edge.igd.client_a",
        "file sections.network.edge.igd.client_b",
    )},
    **{"owner diagnostics.network." + model + "." + name: ("TestIGDBeforeControl", "TestIGDWithControl")
       for model, names in {"igdCommand": ("action", "id", "source"),
                            "igdSnapshot": ("disabled", "grants", "now", "state")}.items() for name in names},
    **{"owner diagnostics.network." + model + "." + name: ("TestBeforeReservePanel", "TestWithReservePanel")
       for model, names in {"ReserveSettings": ["down", "first", "pause", "return", "up"],
                            "ReserveRequest": ["action", "confirm", "expires", "member", "receipt", "revision", "seconds", "settings"]}.items() for name in names},
    **{"owner diagnostics.network.flowPlan." + name: ("TestBeforeFlowReserve", "TestWithFlowReserve")
       for name in ("backup", "capacity", "health", "lifetime_seconds")},
    **{"owner diagnostics.network.groupRequest." + name: ("TestBeforeGroupSession", "TestWithGroupSession")
       for name in ("action", "certificate", "feed", "generation", "group", "member", "profile")},
    **{"owner diagnostics.pathpolicy." + model + "." + name: ("TestBeforeReserveSimulation", "TestWithReserveSimulation")
       for model, names in {"ReservePolicy": ["allow_direct", "cooldown_ms", "down", "family", "generation", "order", "protocol", "return", "scope", "ttl_ms", "up"],
                            "ReserveTarget": ["id", "kind"],
                            "ReserveEvent": ["action", "at_ms", "family", "generation", "protocol", "sampled_ms", "seq", "states", "target", "until_ms"]}.items() for name in names},
    **{"owner diagnostics.pathpolicy." + model + "." + name: ("TestBeforeLiveEditor", "TestWithLiveEditor")
       for model, names in {"EditorPolicy": ("aliases", "groups", "rules"),
                            "EditorRule": ("destination", "id", "profile", "protocol", "source"),
                            "SourceGroup": ("id", "members", "name")}.items() for name in names},
    **{"owner zapret.privilegedagent.zapBinding." + name: ("TestBeforeZapBinding", "TestWithZapBinding")
       for name in ("generation", "profile", "revision", "rule")},
    **{"owner proxy.network.managedGrant." + name: ("TestBeforeManagedProxy", "TestWithManagedProxy")
       for name in ("domain", "fingerprint", "generation", "lan", "policy", "revision", "source", "wan")},
    **{"owner vpn.router-api.vpnReceipt." + name: ("TestBeforeVPNReceipt", "TestWithVPNReceipt")
       for name in ("action", "confirm", "confirm_direct", "password", "revision", "ticket")},
    **{"owner vpn.vpn.startupPolicy." + name: ("TestBeforeLocalVPNStartup", "TestWithLocalVPNStartup")
       for name in ("digest", "generation", "ports", "resolver", "role", "strict", "token")},
    "owner vpn.vpn.bootPolicy.client": ("TestClientBeforeBootGuard", "TestClientWithBootGuard"),
    "owner vpn.vpn.bootPolicy.lan": ("TestClientBeforeBootGuard", "TestClientWithBootGuard"),
    "owner vpn.vpn.Request.confirm_direct": ("TestClientBeforeDirectConfirmation", "TestClientWithDirectConfirmation"),
    "owner vpn.vpn.Request.resolver": ("TestClientBeforeSessionResolver", "TestClientWithSessionResolver"),
    "owner vpn.vpn.Request.preshared_key": ("TestClientBeforePSKEdit", "TestClientWithPSKEdit"),
    "owner vpn.vpn.Request.psk_action": ("TestClientBeforePSKEdit", "TestClientWithPSKEdit"),
}


def baseline():
    data = BASE.read_text(encoding="utf-8")
    if hashlib.sha256(data.encode()).hexdigest() != BASE_SHA:
        raise ValueError("historical portability fixture changed")
    return set(data.splitlines())


def check_contract(expected, current, extensions, tests):
    missing = expected - current
    if missing:
        raise ValueError("lost capability: " + ", ".join(sorted(missing)))
    for field in sorted((current - expected) | set(extensions)):
        pair = extensions.get(field, ())
        if field not in current - expected or len(pair) != 2 or len(set(pair)) != 2:
            raise ValueError("expected old and new tests: " + field)
        for test in pair:
            if not tests.get(test) or field.split()[1] not in tests[test]:
                raise ValueError("missing field case: " + field + " in " + test)


def contract():
    import settings_coverage as coverage

    rows = coverage.load()
    coverage.validate(rows, coverage.discover())
    root = coverage.ROOT
    api = root / "backend/cmd/router-api"
    source = (api / "snapshot_coverage.go").read_text("utf-8")
    table = source.split("var snapshotAdapters =", 1)[1].split("\n}", 1)[0]
    groups = re.findall(r'^\s*\{"([^"]+)", "([^"]+)"', table, re.MULTILINE)
    actual = ["adapter " + name + " " + use for name, use in groups]
    actual += ["owner " + f["id"] for r in rows for f in coverage.field_table(r)]
    reference = (root / "docs/portable-fields.md").read_text("utf-8")
    actual += ["file " + key for key in re.findall(r"^\| `([^`]+)` \|", reference, re.MULTILINE)]
    if len(actual) != len(set(actual)) or len(groups) != len(dict(groups)):
        raise ValueError("duplicate capability")
    tests = {}
    if EXTENSIONS:
        for folder in (api, root / "backend/internal/portable"):
            for path in folder.glob("*_test.go"):
                text = path.read_text("utf-8")
                for name, body in re.findall(r"^func (Test\w+)\(t \*testing.T\) \{(.*?)^\}", text, re.M | re.S):
                    if name in tests:
                        raise ValueError("ambiguous test: " + name)
                    tests[name] = body
    check_contract(baseline(), set(actual), EXTENSIONS, tests)
    for name in sorted({r["id"] for r in rows} ^ set(dict(groups))):
        raise ValueError("owner and adapter disagree: " + name)
    return dict(groups)


def differences(expected, actual, allowed):
    """Report only documented field IDs. Never reuse arbitrary input keys as labels."""
    result = set()

    def visit(a, b, path):
        if type(a) is type(b) is dict:
            for key in a.keys() | b.keys():
                child = (path + "." if path else "") + key
                if child not in allowed:
                    result.add("unknown-field")
                elif key not in a or key not in b:
                    result.add(child)
                else:
                    visit(a[key], b[key], child)
        elif type(a) is type(b) is list:
            if len(a) != len(b):
                result.add(path)
            for x, y in zip(a, b):
                visit(x, y, path + "[]")
        elif type(a) is not type(b) or a != b:
            result.add(path or "document")

    visit(expected, actual, "")
    return sorted(result)


def compare(expected, actual):
    allowed = {line[5:] for line in baseline() | set(EXTENSIONS) if line.startswith("file ")}
    changed = differences(expected, actual, allowed)
    if changed:
        raise ValueError("portable field IDs: " + ", ".join(changed))


def canonical(binary, command, raw):
    result = subprocess.run([binary, "config-document", command], input=raw,
                            capture_output=True, timeout=15)
    if result.returncode or result.stderr:
        raise ValueError("configuration conversion failed: " + command)
    return result.stdout


def pair_check(binary, pair, expected):
    direct = canonical(binary, "check", pair["json"].encode())
    reverse = canonical(binary, "from-yaml", pair["yaml"].encode())
    compare(expected, json.loads(direct))
    compare(expected, json.loads(reverse))
    if direct != reverse or canonical(binary, "to-yaml", direct) != pair["yaml"].encode():
        raise ValueError("noncanonical pair")


if __name__ == "__main__":
    for group, use in sorted(contract().items()):
        print(group, use)
