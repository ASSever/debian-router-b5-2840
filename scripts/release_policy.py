"""Validate a manual release from the reviewed main checkout before signing."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".agents/skills/roadmap-step/scripts"))
from next_step import STEP_ROW, next_step


CYCLE = "1.1.0"
WORKFLOW = "ASSever/debian-router-b5-2840/.github/workflows/release.yml@refs/heads/main"
NOTES = "docs/release-next.md"
JOURNAL = "docs/roadmap.md"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode("utf-8").strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


DEFERRAL = "По решению владельца только аппаратная приёмка 184 отложена на время шагов 185–194."
DEFERRAL_205 = "Владелец продлил отсрочку только аппаратной приёмки 184 после шагов 185–194 до завершения шагов 195–205."
DEFERRAL_215 = "Владелец продлил отсрочку только аппаратной приёмки 184 после серий 185–194 и 195–205 до завершения шагов 206–215."
HARDWARE_WINDOWS = {
    DEFERRAL: (185, 194),
    DEFERRAL_205: (195, 205),
    DEFERRAL_215: (206, 215),
}
BASE_TAG = "v1.1.0-rc.39"
BASE_SOURCE = "9d3eaa9b4cad6ccb161ae1a9cf015b5afea05ff3"
BASE_ARCHIVE = "8482706db2db37069d93b99158f99af10bf5409e3bf9d4c19c6f87ff4f52fd1f"
UI_WINDOW = "Владелец сохранил отсрочку аппаратной приёмки 184 только для окна UI-01–24 после 215."
UI_BASE_TAG = "v1.1.0-rc.71"
UI_BASE_SOURCE = "2653b984ac07fed88a80a92903001b4775a5bcbd"
UI_CONTINUATION = "Владелец продлил отсрочку аппаратной приёмки 184 только для окна UI-25–48 после приёмки UI-01–24."
UI_24_TAG = "v1.1.0-rc.96"
UI_24_SOURCE = "6b6f9b03265aec7290bc15a3f7cd857c23e02227"
UI_24_ARCHIVE = "8ef2ddc963ea854c1c9b421be7362ac833bcd2b5614181d967ca434468b578be"


def deferred_candidate(journal):
    """Only a unique owner decision on row 184 opens its fixed window."""
    _, first = next_step(journal)
    require(first and first[:2] == ("184", "b5-pending"), "Expected only step 184 deferred")
    decisions = [d for d in HARDWARE_WINDOWS if d in first[3]]
    require(len(decisions) == 1 and sum(journal.count(d) for d in HARDWARE_WINDOWS) == 1
            and first[3].count("(#report-184)") == 1,
            "Missing or ambiguous hardware deferral")
    decision, = decisions
    start, end = HARDWARE_WINDOWS[decision]
    anchor = '<a id="report-184"></a>'
    require(journal.count(anchor) == 1, "Missing or duplicate report for step 184")
    report = journal.split(anchor)[1].split('<a id="report-', 1)[0].split("\n## ", 1)[0]
    evidence = [line for line in report.splitlines() if line.startswith("**Публикация.**")]
    require(len(evidence) == 1 and all(item in evidence[0] for item in (
        f"/releases/tag/{BASE_TAG})", f"`{BASE_SOURCE}`", f"`{BASE_ARCHIVE}`")),
        "Unverified reference for the deferred release")

    rows = [tuple(cell.strip() for cell in m.groups()) for line in journal.splitlines()
            if (m := STEP_ROW.fullmatch(line))]
    require(len(rows) == 220, "Incomplete roadmap")
    # next_step already checked every number, status and the verified prefix.
    if start > 185:
        require(all(row[1] == "verified" for row in rows[184:start-1]), "Previous window not accepted")
        require(journal.count("(#report-184)") == 1 and first[3].endswith(decision)
                and report.lstrip().startswith("### Выполнение шага 184 · ")
                and evidence[0].count("/releases/tag/") == 1
                and f"[{BASE_TAG}](https://github.com/ASSever/debian-router-b5-2840/releases/tag/{BASE_TAG})" in evidence[0],
                "Incorrect deferred report")
        plan = (ROOT / "docs/roadmap-v2.md").read_text(encoding="utf-8")
        headings = re.findall(r"^### Шаг (\d+)\. (.+)$", plan, re.M)
        require(headings == [(n, title) for n, _, title, _ in rows[148:]],
                "Unexpected V2 title or number")
        for number, _, _, criterion in rows[148:]:
            require(criterion.count(f"[Критерии шага {number}](roadmap-v2.md#step-{number})") == 1,
                    "Unexpected V2 reference")
    current = None
    for number, status, title, criterion in rows[start - 1:]:
        if current is None and int(number) <= end:
            if status != "verified":
                current = (number, status, title, criterion)
        else:
            require(status == "planned", "Another candidate or out-of-order acceptance")
    return current


def ui_candidate(journal, tags=None):
    """Keep the original V2 selector and require its complete, closed 215 window."""
    require(DEFERRAL_215 in journal and deferred_candidate(journal) is None,
            "Expected all steps through 215 except the deferred hardware acceptance")
    if tags is not None:
        require(tags.get(BASE_TAG) == BASE_SOURCE and tags.get(UI_BASE_TAG) == UI_BASE_SOURCE,
                "Missing or moved base release")
    anchor = '<a id="ui-series"></a>'
    require(journal.count(anchor) == journal.count(UI_WINDOW) == 1, "Missing or ambiguous UI window")
    section = journal.split(anchor)[1].split("\n## ", 2)
    require(len(section) >= 2 and UI_WINDOW in section[1], "Missing UI window decision")
    continuation = UI_CONTINUATION in journal
    if continuation:
        require(journal.count(UI_CONTINUATION) == 1 and UI_CONTINUATION in section[1],
                "Missing or ambiguous second UI window")
        if tags is not None:
            require(tags.get(UI_24_TAG) == UI_24_SOURCE, "Missing or moved UI-24 release")
        report = section[1].partition('<a id="report-ui-24"></a>')[2].split('<a id="report-', 1)[0]
        evidence = [line for line in report.splitlines() if line.startswith("**") and
                    f"/releases/tag/{UI_24_TAG})" in line]
        require(len(evidence) == 1 and all(item in evidence[0] for item in (
            f"[{UI_24_TAG}](https://github.com/ASSever/debian-router-b5-2840/releases/tag/{UI_24_TAG})",
            f"`{UI_24_SOURCE}`", f"`{UI_24_ARCHIVE}`")), "Unverified UI-24 release")
    plan = (ROOT / "docs/roadmap-ui.md").read_text(encoding="utf-8")
    cards = re.findall(r"^### (UI-\d\d)\. (.+)$", plan, re.M)
    require([key for key, _ in cards] == [f"UI-{n:02}" for n in range(1, 49)], "Invalid UI plan")
    rows = [line for line in journal.splitlines() if re.match(r"^\s*\|\s*UI-", line)]
    require(len(rows) == len(cards), "Incomplete or duplicate UI register")
    register = set(section[1].splitlines())
    current = None
    for i, (line, (key, title)) in enumerate(zip(rows, cards), start=1):
        require(line in register, "UI row outside its register")
        cells = [part.strip() for part in line.split("|")]
        require(len(cells) == 6 and not cells[0] and not cells[-1] and cells[1] == key
                and cells[3] == title and cells[4].count(f"[Карточка {key}](roadmap-ui.md#{key.lower()})") == 1,
                f"Invalid {key} row")
        status = cells[2]
        if continuation and i <= 24:
            ref = f"report-{key.lower()}"
            require(status == "verified" and cells[4].count(f"(#{ref})") == 1
                    and journal.count(f'<a id="{ref}"></a>') == 1, f"Missing acceptance of {key}")
        elif current is None and (i <= 24 or continuation):
            require(status in ("planned", "b5-pending", "verified"), "Invalid UI status")
            if status != "verified":
                current = (key, status, title, cells[4])
        else:
            require(status == "planned", "Out-of-order or unapproved UI step")
    return current


def release_step(journal, tags=None):
    _, pending = next_step(journal)
    if UI_WINDOW in journal or UI_CONTINUATION in journal:
        candidate = ui_candidate(journal, tags)
        require(candidate and candidate[1] == "b5-pending", "Expected an approved UI release candidate")
        return candidate[0]
    if re.search(r"^\|\s*184\s*\|\s*b5-pending\s*\|", journal, re.M):
        pending = deferred_candidate(journal)
        if tags is not None:
            require(tags.get(BASE_TAG) == BASE_SOURCE, "Missing or moved deferred release tag")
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


def remote_tags(refs):
    tags = {}
    for line in refs.splitlines():
        sha, ref = line.split()
        name = ref.removeprefix("refs/tags/")
        require(name not in tags, "Duplicate tag")
        tags[name] = sha
    return tags


def main():
    env = os.environ
    journal = (ROOT / JOURNAL).read_text(encoding="utf-8")
    tags = remote_tags(git("ls-remote", "--refs", "--tags", "origin", f"refs/tags/v{CYCLE}*"))
    step = release_step(journal, tags)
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
