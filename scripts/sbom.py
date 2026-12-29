"""Emit reviewed Go module and npm lock inventories from the repository root."""
import json
import re
from pathlib import Path

LICENSES = {
    "BSD-3-Clause": """
        filippo.io/age filippo.io/hpke github.com/google/go-cmp github.com/google/uuid
        github.com/remyoudompheng/bigfft golang.org/x/crypto golang.org/x/net
        golang.org/x/sync golang.org/x/sys golang.org/x/term golang.org/x/text modernc.org/libc
        modernc.org/mathutil modernc.org/memory modernc.org/sqlite
    """,
    "BSD-2-Clause": "github.com/gorilla/websocket",
    "MIT": """
        github.com/dustin/go-humanize github.com/josharian/native github.com/mattn/go-isatty
        github.com/mdlayher/genetlink github.com/mdlayher/netlink github.com/mdlayher/socket
        github.com/ncruces/go-strftime github.com/skip2/go-qrcode
        golang.zx2c4.com/wireguard golang.zx2c4.com/wireguard/wgctrl
    """,
    "Apache-2.0 AND MIT": "go.yaml.in/yaml/v4",
    "EPL-2.0 OR EDL-1.0": "github.com/eclipse/paho.mqtt.golang",
}


def inventory():
    licenses = {name: key for key, names in LICENSES.items() for name in names.split()}
    sums = {}
    for line in Path("backend/go.sum").read_text().splitlines():
        name, version, digest = line.split()
        sums[name, version] = digest
    mod = Path("backend/go.mod").read_text()
    for name, version, indirect in re.findall(r"^\s+(\S+) (v\S+)( // indirect)?$", mod, re.M):
        yield ("go-indirect" if indirect else "go", name, version, licenses[name], sums[name, version])
    lock = json.loads(Path("frontend/package-lock.json").read_bytes())
    for path, pkg in lock["packages"].items():
        if not path:
            continue
        if not pkg["resolved"].startswith("https://registry.npmjs.org/"):
            raise ValueError(path)
        yield ("npm-dev" if pkg.get("dev") else "npm", path, pkg["version"], pkg["license"], pkg["integrity"])


if __name__ == "__main__":
    print("scope", "module_or_lock_path", "version", "primary_license", "integrity", sep="\t")
    for item in sorted(inventory()):
        print(*item, sep="\t")
