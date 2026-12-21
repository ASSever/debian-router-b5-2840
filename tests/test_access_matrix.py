"""Keep the HTTP role inventory aligned with both router muxes."""
import re
import unittest
from pathlib import Path

ROOT = Path("backend/cmd/router-api")
TABLE = ROOT / "testdata/access.tsv"


def inventory():
    source = "\n".join(p.read_text(encoding="utf-8") for p in ROOT.glob("*.go") if not p.name.endswith("_test.go"))
    constants = dict(re.findall(r'const (\w+Route)\s*=\s*"(/api/[^"]+)"', source))
    roles = {
        "/healthz": "public",
        "/api/auth/login": "login",
        "/api/auth/password": "session",
        "/api/auth/session": "session",
    }
    rows = []
    actions = []
    for line in source.splitlines():
        if "for _, action := range []string{" in line:
            actions = re.findall(r'"([^"]+)"', line)
        if "mux.Handle" not in line or "ui)" in line or 'mux.Handle("/", handler)' in line:
            continue
        match = re.search(r'mux.Handle(?:Func)?\("([A-Z]+) ([^"]*)"(?:\+(\w+))?,', line)
        if not match:
            raise ValueError(f"unclassified registration: {line}")
        method, prefix, suffix = match.groups()
        for path in ([prefix+a for a in actions] if suffix == "action" else [prefix + (constants[suffix] if suffix else "")]):
            role = "logout" if method == "DELETE" and path == "/api/auth/session" else roles.get(path, "admin")
            rows.append(f"{method}\t{path}\t{role}")
    return sorted(rows)


class Matrix(unittest.TestCase):
    def test_inventory(self):
        self.assertEqual(TABLE.read_text(encoding="utf-8").splitlines(), inventory())
