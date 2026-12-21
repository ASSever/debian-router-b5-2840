"""Read the installed suite's local APT metadata. Never fetch, lock or install."""
import json
import os
import shutil
import time
from pathlib import Path

import apt_pkg


def local_counts(cache, sources, policy, suite):
    security = set()
    timestamps = []
    indexed = False
    for index in cache.file_list:
        if index.index_type != "Debian Package Index":
            continue
        source = sources.find_index(index)
        if not source or not source.is_trusted:
            continue
        indexed = True
        if index.label == "Debian-Security" and index.codename == suite + "-security":
            security.add(index.id)
            timestamps.append(os.stat(index.filename).st_mtime)
    if not indexed:
        return {}

    updates = available = installed = 0
    for package in cache.packages:
        current = package.current_ver
        if not current:
            continue
        candidate = policy.get_candidate_ver(package)
        if candidate and apt_pkg.version_compare(candidate.ver_str, current.ver_str) > 0:
            updates += 1
        versions = [v.ver_str for v in package.version_list
                    if any(f.id in security for f, _ in v.file_list)]
        if any(apt_pkg.version_compare(v, current.ver_str) > 0 for v in versions):
            available += 1
        elif current.ver_str in versions:
            installed += 1
    if not security:
        return {"updates": updates}
    return dict(updates=updates, available=available, installed=installed,
                age_hours=max(0, int((time.time() - min(timestamps)) / 3600)))


def main():
    apt_pkg.init()
    for key in ("pkgcache", "srcpkgcache"):
        apt_pkg.config.set("Dir::Cache::" + key, "")
    sources = apt_pkg.SourceList()
    sources.read_main_list()
    cache = apt_pkg.Cache(None)
    policy = apt_pkg.Policy(cache)
    policy.read_pinfile(apt_pkg.config.find_file("Dir::Etc::preferences"))
    policy.read_pindir(apt_pkg.config.find_dir("Dir::Etc::preferencesparts"))
    report = local_counts(cache, sources, policy, "trixie")
    report["interrupted"] = any(p.name.isdecimal() for p in Path("/var/lib/dpkg/updates").iterdir()) or any(
        p.current_state in (apt_pkg.CURSTATE_HALF_INSTALLED, apt_pkg.CURSTATE_HALF_CONFIGURED,
                            apt_pkg.CURSTATE_UNPACKED) for p in cache.packages
    )
    report["low_space"] = min(shutil.disk_usage(p).free for p in ("/", "/var", "/boot")) < 256 * 1024**2
    print(json.dumps(report))


if __name__ == "__main__":
    main()
