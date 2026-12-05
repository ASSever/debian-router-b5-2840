#!/usr/bin/env python3
"""Validate the ownership inventory and optionally list file observations."""

import argparse
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import stat


ROOT = Path(__file__).resolve().parents[1]
HEADER = "| Kind | Identifier | Policy | Owner / source | Fingerprint |"
KINDS = {
    "file", "link", "unit", "nft", "route-table", "rule", "mark", "queue",
    "socket", "listener", "lock",
}


@dataclass(frozen=True)
class Resource:
    kind: str
    identifier: str
    policy: str
    marker: str


def canonical(kind, identifier):
    if kind in {"file", "link"} or (kind == "lock" and identifier.startswith("/")):
        path = PurePosixPath(identifier)
        if path.root != "/" or ".." in path.parts or str(path) != identifier or identifier == "/":
            raise ValueError(f"invalid absolute path {identifier}")
    if kind in {"route-table", "rule"}:
        family, _, number = identifier.partition(":")
        if family not in {"ipv4", "ipv6"} or not number.isascii() or not number.isdecimal():
            raise ValueError(f"invalid {kind} {identifier}")
        return f"{family}:{int(number)}"
    if kind in {"mark", "queue"}:
        if not re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", identifier):
            raise ValueError(f"invalid {kind} {identifier}")
        number = int(identifier, 16 if identifier.lower().startswith("0x") else 10)
        if kind == "mark" and (number == 0 or number >= 2**32 or number & (number - 1)):
            raise ValueError(f"invalid reserved mark bit {identifier}")
        if kind == "queue" and number >= 2**16:
            raise ValueError(f"invalid queue {identifier}")
        return str(number)
    return identifier


def read_registry(contents):
    _, found, table = contents.partition(HEADER + "\n")
    if not found:
        raise ValueError("ownership table is missing")
    resources = {}
    seen_paths = set()
    for line in table.splitlines()[1:]:
        if not line.startswith("|"):
            break
        kind, identifier, policy, owner, marker = (cell.strip() for cell in line.strip("|").split("|"))
        identifier = identifier.strip("`")
        marker = "" if marker == "—" else marker.strip("`")
        if kind not in KINDS or policy not in {"managed", "conditional", "external"} or not owner:
            raise ValueError(f"invalid ownership row: {line}")
        if marker and (kind != "file" or policy == "external"):
            raise ValueError(f"unexpected ownership marker for {identifier}")
        key = kind, canonical(kind, identifier)
        if key in resources or identifier in seen_paths:
            raise ValueError(f"duplicate {kind} {identifier}")
        if identifier.startswith("/"):
            seen_paths.add(identifier)
        resources[key] = Resource(kind, identifier, policy, marker)
    missing = KINDS - {kind for kind, _ in resources}
    if missing:
        raise ValueError(f"missing ownership kinds: {', '.join(sorted(missing))}")
    return resources


def check_backup(resources, source):
    match = re.search(r"var backupPaths = \[\]string\{([^}]+)\}", source)
    if not match:
        raise ValueError("backupPaths is missing")
    paths = re.findall(r'^\s*"([^"]+)",\s*$', match[1], re.MULTILINE)
    if not paths or len(paths) != len(set(paths)):
        raise ValueError("backupPaths is empty or has duplicates")
    for path in paths:
        entry = resources.get(("file", "/" + path))
        if entry is None or entry.policy == "external":
            raise ValueError(f"backup path lacks router ownership: /{path}")


def inspect_path(root, identifier):
    path = root
    parts = PurePosixPath(identifier).parts[1:]
    for index, part in enumerate(parts):
        path /= part
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return path, "absent"
        except OSError:
            return path, "unreadable"
        if stat.S_ISLNK(mode):
            return path, "symlink" if index == len(parts) - 1 else "parent-symlink"
        if index < len(parts) - 1 and not stat.S_ISDIR(mode):
            return path, "invalid-parent"
    return path, "present"


def observe(root, entry):
    path, status = inspect_path(root, entry.identifier)
    if status != "present":
        return status
    if entry.policy == "external":
        return "external"
    if not entry.marker:
        return "present-unverified"
    if not stat.S_ISREG(path.lstat().st_mode):
        return "unexpected-type"
    try:
        with path.open("rb") as stream:
            matches = stream.readline(512).startswith(entry.marker.replace(r"\n", "\n").encode())
    except OSError:
        return "unreadable"
    return "marker-matches" if matches else "foreign-marker"


def unlisted_network_files(root, resources):
    for prefix in ("/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network"):
        directory, status = inspect_path(root, prefix)
        if status != "present" or not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            identifier = prefix + "/" + path.name
            if path.suffix in {".network", ".netdev", ".link"} and ("file", identifier) not in resources:
                yield identifier
            if path.name.endswith((".network.d", ".netdev.d", ".link.d")) and not path.is_symlink() and path.is_dir():
                for child in sorted(path.glob("*.conf")):
                    fragment = identifier + "/" + child.name
                    if ("file", fragment) not in resources:
                        yield fragment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=ROOT / "docs/config-inventory.md")
    parser.add_argument("--backup-source", type=Path, default=ROOT / "backend/internal/privilegedagent/backup.go")
    parser.add_argument("--root", type=Path)
    args = parser.parse_args()
    try:
        resources = read_registry(args.inventory.read_text(encoding="utf-8"))
        check_backup(resources, args.backup_source.read_text(encoding="utf-8"))
        print(f"PASS ownership registry ({len(resources)} resources)")
        if args.root is not None:
            for entry in resources.values():
                if entry.identifier.startswith("/"):
                    print(observe(args.root, entry), entry.policy, entry.identifier, sep="\t")
            for identifier in unlisted_network_files(args.root, resources):
                print("unlisted", "external", identifier, sep="\t")
    except (OSError, ValueError) as error:
        parser.exit(1, f"inventory: {error}\n")


if __name__ == "__main__":
    main()
