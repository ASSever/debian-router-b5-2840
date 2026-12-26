"""Validate a manual release from the reviewed main checkout before signing."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".agents/skills/roadmap-step/scripts"))
from next_step import next_step


CYCLE = "1.1.0"
WORKFLOW = "ASSever/debian-router-b5-2840/.github/workflows/release.yml@refs/heads/main"
NOTES = "docs/release-next.md"
JOURNAL = "docs/roadmap.md"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode("utf-8").strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def release_step(journal):
    _, pending = next_step(journal)
    require(pending and pending[1] == "b5-pending", "Expected a merged step awaiting acceptance")
    step = int(pending[0])
    require(149 <= step <= 220, "Step outside the release cycle")
    return step


def validate_request(env, head, step, tags):
    require(env["GITHUB_EVENT_NAME"] == "workflow_dispatch"
            and env["GITHUB_REF"] == "refs/heads/main"
            and env["GITHUB_WORKFLOW_REF"] == WORKFLOW, "Unexpected release origin")
    require(re.fullmatch("[0-9a-f]{40}", head)
            and head == env["REVIEWED"] == env["GITHUB_SHA"], "Unreviewed source")
    version = env["CANDIDATE"]
    require("v" + CYCLE not in tags and "v" + version not in tags, "Release tag already exists")
    prefix = "v" + CYCLE + "-rc."
    numbers = []
    for tag in tags:
        if tag.startswith(prefix):
            number = tag.removeprefix(prefix)
            require(re.fullmatch("[1-9][0-9]{0,8}", number), "Invalid RC tag in remote history")
            numbers.append(int(number))
    last = max(numbers, default=0)
    if step == 220:
        require(version == CYCLE and last > 0, "Stable requires the final candidate")
        require(re.fullmatch("[0-9a-f]{64}", env["ACCEPTED"]), "Missing accepted SHA-256")
        return f"{CYCLE}-rc.{last}"
    require(not env["ACCEPTED"] and last < 999999999 and version == f"{CYCLE}-rc.{last + 1}",
            "Expected the next RC number and no stable digest")
    return ""


def validate_notes(version, step, notes, installer, readme):
    digest = hashlib.sha256(installer).hexdigest()
    require(notes.startswith(f"# Debian Router {version} · Шаг {step}\n"), "Stale release notes")
    require("(docs/release-next.md)" in readme, "Missing release instructions")
    download = f"/releases/download/v{version}/install.sh ./debian-router-install.sh SHA256:{digest}"
    require(download in notes and f"--install-version {version}\n" in notes
            and notes.count(digest) == 2, "Incorrect installer pin or version")


def validate_promotion(journal, previous, source, digest, candidate_journal, changed):
    require(release_step(candidate_journal) == 219, "Expected the final RC build commit")
    row, = [line for line in journal.splitlines() if line.startswith("| 219 | verified |")]
    for evidence in ("v" + previous, source, digest):
        require(re.search(r"(?<![\w.-])" + re.escape(evidence) + r"(?![\w-])", row),
                "Missing accepted tag, commit or archive digest in step 219")
    require(set(changed) <= {JOURNAL, NOTES, "README.md"}, "Source changed after RC acceptance")


def main():
    env = os.environ
    journal = (ROOT / JOURNAL).read_text(encoding="utf-8")
    step = release_step(journal)
    refs = git("ls-remote", "--refs", "--tags", "origin", f"refs/tags/v{CYCLE}*")
    tags = {}
    for line in refs.splitlines():
        sha, ref = line.split()
        tags[ref.removeprefix("refs/tags/")] = sha
    head = git("rev-parse", "HEAD")
    previous = validate_request(env, head, step, tags)
    version = env["CANDIDATE"]
    validate_notes(version, step, (ROOT / NOTES).read_text(encoding="utf-8"),
                   (ROOT / "install.sh").read_bytes(), (ROOT / "README.md").read_text(encoding="utf-8"))
    source = ""
    if previous:
        source = tags["v" + previous]
        git("merge-base", "--is-ancestor", source, head)
        validate_promotion(journal, previous, source, env["ACCEPTED"], git("show", f"{source}:{JOURNAL}"),
                           git("diff", "--no-renames", "--name-only", source, head).splitlines())
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"value={version}\nstep={step}\nprevious={previous}\nsource={source}", file=output)


if __name__ == "__main__":
    main()
