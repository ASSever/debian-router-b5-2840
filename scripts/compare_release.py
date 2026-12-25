"""Compare trusted release archives without extracting them."""
import hashlib
import sys
import tarfile


def manifest(path, version):
    prefix = "debian-router-b5-2840-" + version
    result = {}
    with tarfile.open(path, "r:gz") as archive:
        for entry in archive:
            root, _, name = entry.name.partition("/")
            if (root != prefix or name in result or (not name and not entry.isdir())
                    or (name and any(x in ("", ".", "..") for x in name.split("/")))):
                raise ValueError("unexpected path or duplicate member")
            if entry.isdir():
                digest = None
            elif entry.isfile():
                with archive.extractfile(entry) as stream:
                    checksum = hashlib.sha256()
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        checksum.update(block)
                    digest = checksum.digest()
            else:
                raise ValueError("unexpected member type")
            if name == "VERSION":
                if digest != hashlib.sha256((version + "\n").encode()).digest():
                    raise ValueError("VERSION mismatch")
                digest = "checked"
            result[name] = (entry.mode, entry.uid, entry.gid, digest)
    if "VERSION" not in result or "web/index.html" not in result:
        raise ValueError("incomplete package")
    return result


def compare(before, previous, after, version):
    expected = manifest(before, previous)
    actual = manifest(after, version)
    if expected != actual:
        raise ValueError("payload, owner or permissions changed since candidate")
    print(f"PASS {len(actual)} members, only package prefix and VERSION may differ")


if __name__ == "__main__":
    compare(*sys.argv[1:])
