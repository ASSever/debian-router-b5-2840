"""Verify the frozen plans in the actual GitHub event tree, before running tests."""

import hashlib
import os
import re
import subprocess
import sys


V1 = "docs/roadmap-v1.md"
V2 = "docs/roadmap-v2.md"
# Bootstrap trust independently of the candidate's working-tree test. Once
# both plans exist, the event's base tree supplies both accepted blob IDs.
FIRST_IMPORT = {
    V1: "08ef957ec088c378bad42032cefbed6db751c3a0cdb188c78866f894b7f5b836",
    V2: "c9ba322c11cc3356be7a07e8e9d4e0a9d7b003d08a0291ae6732e3b27dcbc7ae",
}


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args])


def event_sha(name):
    value = os.environ.get(name, "")
    if not re.fullmatch("[0-9a-f]{40}", value):
        raise ValueError(f"Missing or invalid {name}")
    return value


def main_fork_point(result):
    # A new branch has no before. Manual runs use the same comparison, which
    # checks only the selected snapshot when it is already on main.
    options = ["--no-tags"]
    if git("rev-parse", "--is-shallow-repository").strip() == b"true":
        options.append("--unshallow")
    git("fetch", *options, "origin", "refs/heads/main", result)
    bases = git("merge-base", "--all", "FETCH_HEAD", result).decode().splitlines()
    if len(bases) != 1:
        raise ValueError("Expected one common ancestor with main")
    return bases[0]


def event_base(event, result):
    if event == "pull_request":
        base = event_sha("PR_BASE")
        # Read the raw parents even in a depth-one checkout.
        header = git("cat-file", "commit", result).split(b"\n\n", 1)[0]
        parents = re.findall(rb"^parent ([0-9a-f]{40})$", header, re.M)
        if parents != [base.encode(), event_sha("PR_HEAD").encode()]:
            raise ValueError("Expected the pull request merge result")
        return base
    if event == "push":
        before = event_sha("PUSH_BEFORE")
        if before != "0" * 40:
            return before
    elif event != "workflow_dispatch":
        raise ValueError("Unsupported GitHub event")
    return main_fork_point(result)


def plan_blobs(commit, *, allow_missing_v2=False):
    if git("cat-file", "-t", commit).strip() != b"commit":
        raise ValueError(f"Expected a commit at {commit}")
    # Traverse the tree without a case-sensitive path filter. Include trees
    # so a directory at a reserved path cannot look like an absent file.
    blobs = {}
    for entry in git("ls-tree", "-rzt", commit).split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        path = os.fsdecode(raw_path)
        if path.casefold() not in (V1, V2):
            continue
        mode, kind, oid = metadata.decode().split()
        if path not in (V1, V2) or path in blobs or (mode, kind) != ("100644", "blob"):
            raise ValueError(f"Unexpected plan path, type or mode in {commit}: {path!r}")
        if git("cat-file", "-t", oid).strip() != b"blob":
            raise ValueError(f"Invalid blob at {commit}:{path}")
        blobs[path] = oid
    if V1 not in blobs or (V2 not in blobs and not allow_missing_v2):
        raise ValueError(f"Missing required plan in {commit}")
    return blobs


def check_transition(base, result):
    previous = plan_blobs(base, allow_missing_v2=True)
    current = plan_blobs(result)
    for path, oid in previous.items():
        if current[path] != oid:
            raise ValueError(f"Changed frozen plan: {path}")
    if V2 not in previous:
        for path, expected in FIRST_IMPORT.items():
            contents = git("cat-file", "blob", current[path])
            if hashlib.sha256(contents).hexdigest() != expected:
                raise ValueError(f"Incorrect plan at first import: {path}")


def main():
    event = os.environ["GITHUB_EVENT_NAME"]
    result = event_sha("GITHUB_SHA")
    if git("rev-parse", "HEAD").decode().strip() != result:
        raise ValueError("Checkout does not match the GitHub event")
    base = event_base(event, result)
    print(f"{event}: comparing roadmap plans in {base} and {result}", flush=True)
    if subprocess.run(["git", "cat-file", "-e", base]).returncode:
        git("fetch", "--no-tags", "--depth=1", "origin", base)
    check_transition(base, result)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Roadmap verification failed: {error}")
