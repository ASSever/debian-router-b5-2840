"""Static trust anchors and offline installer policy, without a network or root."""
import hashlib
import io
import tarfile
from pathlib import Path
import re
import runpy
import sys
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class ReleaseTests(unittest.TestCase):
    def test_pins(self):
        installer = Path("install.sh").read_bytes()
        digest = hashlib.sha256(installer).hexdigest()
        stable = "ce1a523c96ef1fa68ee9fe9ed205b8f6228093777bfa19759dad93a5f225c27e"
        readme = Path("README.md").read_text()
        self.assertEqual(readme.count(stable if "/download/v1.0.0/" in readme else digest), 2)
        self.assertEqual(Path("docs/release-next.md").read_text().count(digest), 2)
        self.assertIn(b'--bundle "$stage/$archive.bundle.json"', installer)
        workflow = Path(".github/workflows/release.yml").read_text()
        self.assertIn('--bundle "$archive.bundle.json"', workflow)
        worker = Path("scripts/upgrade_guard.py").read_bytes()
        self.assertIn(hashlib.sha256(worker).hexdigest().encode(), installer)
        self.assertIn(b'for artifact in "$archive" install.sh upgrade_guard.py', installer)
        self.assertIn("upgrade_guard.py", workflow)
        roots = Path("scripts/sigstore-public.jsonl").read_bytes()
        self.assertIn(hashlib.sha256(roots).hexdigest().encode(), installer)
        for workflow in Path(".github/workflows").glob("*.yml"):
            for action in re.findall(r"uses: (\S+)", workflow.read_text()):
                self.assertRegex(action, r"^actions/[\w-]+@[0-9a-f]{40}$")

    def test_public_metadata_under_restrictive_umask(self):
        source = Path("install.sh").read_text()
        line = next(line for line in source.splitlines() if line.endswith(' "$release_tmp/VERSION"'))
        with tempfile.TemporaryDirectory() as work:
            Path(work, "pkg").mkdir()
            Path(work, "pkg", "VERSION").write_text("test-release\\n")
            script = 'umask 077; stage=$PWD; release_tmp=$PWD; package=pkg; ' + line
            subprocess.run(["sh", "-ec", script], cwd=work, check=True)
            self.assertEqual(Path(work, "VERSION").stat().st_mode & 0o777, 0o644)

    def test_first_agent_state_precedes_proxy_and_guard(self):
        source = Path("install.sh").read_text()
        body = re.search(r"^    ensure_agent_state\(\) \{.*?^    \}$", source, re.M | re.S)[0]
        self.assertLess(source.index("ensure_agent_state /var/lib/debian-router-agent || return 1"),
                        source.index('install -d -m 0700 "$proxy_root"'))
        public = next(line for line in source.splitlines() if 'mkdir -p "$prefix/releases"' in line)
        with tempfile.TemporaryDirectory() as work:
            for mask in ("022", "077"):
                with self.subTest(mask=mask):
                    script = body + '\numask ' + mask + r'''
prefix="$PWD/app"
''' + public + r'''
test "$(stat -c %a "$prefix")" = 755
test "$(stat -c %a "$prefix/releases")" = 755
ensure_agent_state new
test "$(stat -c %a new)" = 700
printf unchanged > new/sentinel
if [ "$(id -u)" = 0 ]; then
    ensure_agent_state new
else
    ! ensure_agent_state new || exit 1
fi
test "$(cat new/sentinel)" = unchanged
mkdir -m 0755 public
ln -s new alias
ln -s missing dangling
touch file
for path in public alias dangling file; do
    if ensure_agent_state "$path"; then exit 1; fi
done
test "$(stat -c %a public)" = 755
test ! -e missing
'''
                    directory = Path(work, mask)
                    directory.mkdir()
                    subprocess.run(["sh", "-ec", script], cwd=directory, check=True)

    def test_redirected_download(self):
        # A tiny metadata limit must not terminate the transport when stdout
        # points to an existing installer log larger than that limit.
        source = Path("install.sh").read_text()
        start = source.index("fetch_asset()")
        fetch = source[start:source.index("verify_origin()", start)]
        with tempfile.TemporaryDirectory() as work:
            helper = Path(work, "helper")
            helper.write_text('#!/bin/sh\necho message\necho log >&2\necho ok > "$3"\n')
            helper.chmod(0o700)
            log = Path(work, "installer.log")
            log.write_bytes(b"x" * 8192)
            script = fetch.replace("/usr/lib/apt/apt-helper", str(helper))
            script += 'stage=$PWD; offline=; fetch_asset metadata url 2 >>installer.log 2>&1\n'
            subprocess.run(["sh", "-ec", script], cwd=work, check=True)
            self.assertEqual((Path(work) / "metadata").read_text(), "ok\n")
            self.assertEqual(log.stat().st_size, 8192)

    def test_candidate_workflow(self):
        source = Path(".github/workflows/release.yml").read_text()
        self.assertIn('--prerelease --latest=false', source)
        self.assertIn('python3 scripts/release_policy.py', source)
        self.assertIn('head_sha=$GITHUB_SHA', source)
        self.assertIn("release/sbom.tsv", source)
        self.assertIn("release/notes.md", source)
        self.assertIn('if [ -n "$PREVIOUS" ]; then flags=(--latest); fi', source)
        self.assertIn('echo "$ACCEPTED  $archive" | sha256sum -c -', source)
        self.assertIn('scripts/compare_release.py', source)
        self.assertIn('git/ref/tags/v$previous', source)
        self.assertLess(source.index('gh api --method POST'), source.index('gh release create'))
        self.assertIn('--verify-tag --target "$GITHUB_SHA"', source)

    def test_deferred_hardware_window(self):
        from scripts import release_policy as p

        def example(number):
            rows = []
            for n in range(1, 221):
                status = "verified" if n < number else "b5-pending" if n == number else "planned"
                criterion = "Result"
                if n == 184:
                    status = "b5-pending"
                    criterion = f"{p.DEFERRAL} [Отчёт](#report-184)."
                rows.append(f"| {n:02d} | {status} | Task | {criterion} |")
            rows += ['<a id="report-184"></a>', "**Публикация.** "
                     f"[tag](/releases/tag/{p.BASE_TAG}) `{p.BASE_SOURCE}` `{p.BASE_ARCHIVE}`"]
            return "\n".join(rows)

        for number in range(185, 195):
            journal = example(number)
            self.assertEqual(p.next_step(journal)[1][0], "184")
            self.assertEqual(p.release_step(journal), number)
            planned = journal.replace(f"| {number} | b5-pending", f"| {number} | planned")
            self.assertEqual(p.deferred_candidate(planned)[:2], (str(number), "planned"))
            with self.assertRaises(ValueError):
                p.release_step(planned)

        finished = example(195).replace("| 195 | b5-pending", "| 195 | planned")
        self.assertIsNone(p.deferred_candidate(finished))
        with self.assertRaises(ValueError):
            p.release_step(finished)
        accepted = example(195).replace("| 184 | b5-pending", "| 184 | verified")
        self.assertEqual(p.release_step(accepted), 195)

        current = example(190)
        for before, after in (
            ("| 107 | verified", "| 107 | b5-pending"), ("| 183 | verified", "| 183 | planned"),
            ("| 184 | b5-pending", "| 184 | planned"), ("| 189 | verified", "| 189 | planned"),
            ("| 191 | planned", "| 191 | b5-pending"), ("| 192 | planned", "| 192 | verified"),
            ("| 220 | planned", "| 220 | b5-pending"), ("| 220 |", "missing"),
            ("| 186 |", "| 187 |"), ("| 190 | b5-pending", "| 190 | pending"),
            (p.DEFERRAL, ""), (p.DEFERRAL, p.DEFERRAL * 2), ("#report-184", "#report-185"),
            (p.BASE_TAG, "v1.1.0-rc.38"), (p.BASE_ARCHIVE, "bad"), (p.BASE_SOURCE, "bad"),
        ):
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                p.release_step(current.replace(before, after))
        for outside in (195, 220):
            with self.assertRaises(ValueError):
                p.release_step(example(outside))

        source = "c" * 40
        tags = {p.BASE_TAG: p.BASE_SOURCE}
        env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF=p.WORKFLOW, GITHUB_SHA=source, REVIEWED=source,
                   CANDIDATE="1.1.0-rc.40", ACCEPTED="")
        step = p.release_step(example(185), tags)
        for invalid in ({}, {p.BASE_TAG: source}):
            with self.assertRaises(ValueError):
                p.release_step(example(185), invalid)
        self.assertEqual(p.validate_request(env, source, step, tags), "")
        with self.assertRaises(ValueError):
            p.validate_request(env | dict(CANDIDATE=p.CYCLE, ACCEPTED="b" * 64), source, step, tags)
        installer = Path("install.sh").read_bytes()
        notes = Path(p.NOTES).read_text()
        version, actual = re.fullmatch(r"# Debian Router (\S+) · Шаг (\d+|UI-\d{2})", notes.splitlines()[0]).groups()
        for v, n in [(version, "invalid"), ("1.1.0-rc.99999", actual)]:
            with self.assertRaises(ValueError):
                p.validate_notes(v, n, notes, installer, Path("README.md").read_text())

    def extended_journal(self):
        from scripts import release_policy as p

        plan = Path("docs/roadmap-v2.md").read_text(encoding="utf-8")
        titles = dict(re.findall(r"^### Шаг (\d+)\. (.+)$", plan, re.M))

        def example(number, decision):
            rows = []
            for n in range(1, 221):
                status = "verified" if n < number else "b5-pending" if n == number else "planned"
                criterion = f"[Критерии шага {n}](roadmap-v2.md#step-{n})."
                if n == 184:
                    status = "b5-pending"
                    criterion += f" [Отчёт](#report-184). {decision}"
                rows.append(f"| {n:02d} | {status} | {titles.get(str(n), 'Task')} | {criterion} |")
            rows += ['<a id="report-184"></a>', "### Выполнение шага 184 · тест",
                     f"**Публикация.** [{p.BASE_TAG}](https://github.com/ASSever/debian-router-b5-2840"
                     f"/releases/tag/{p.BASE_TAG}) `{p.BASE_SOURCE}` `{p.BASE_ARCHIVE}`"]
            return "\n".join(rows)

        return titles, example

    def test_extended_window(self):
        from scripts import release_policy as p

        titles, make = self.extended_journal()
        tags = {p.BASE_TAG: p.BASE_SOURCE, "v1.1.0-rc.49": "a" * 40}

        def example(number):
            return make(number, p.DEFERRAL_205)

        for number in range(195, 206):
            journal = example(number)
            self.assertEqual(p.next_step(journal)[1][:2], ("184", "b5-pending"))
            self.assertEqual(p.release_step(journal, tags), number)
            planned = journal.replace(f"| {number} | b5-pending", f"| {number} | planned")
            self.assertEqual(p.deferred_candidate(planned)[:2], (str(number), "planned"))
            with self.assertRaises(ValueError):
                p.release_step(planned, tags)
            with self.assertRaises(ValueError):
                p.release_step(journal.replace(p.DEFERRAL_205, p.DEFERRAL), tags)
        end = example(206)
        finished = end.replace("| 206 | b5-pending", "| 206 | planned")
        self.assertIsNone(p.deferred_candidate(finished))
        for invalid in [finished, end, example(207), example(220), example(194), example(185)]:
            with self.assertRaises(ValueError):
                p.release_step(invalid, tags)
        self.assertEqual(p.release_step(end.replace("| 184 | b5-pending", "| 184 | verified")), 206)

        current = example(200)
        for before, after in (
            ("| 01 | verified", "| 01 | planned"), ("| 194 | verified", "| 194 | planned"),
            ("| 184 | b5-pending", "| 184 | planned"), ("| 195 | verified", "| 195 | b5-pending"),
            ("| 201 | planned", "| 201 | b5-pending"), ("| 210 | planned", "| 210 | verified"),
            ("| 220 |", "missing"), ("| 199 |", "| 198 |"), ("| 200 | b5-pending", "| 200 | pending"),
            (titles["200"], "Other"), ("#step-198", "#step-197"), ("### Выполнение шага 184", "### Other"),
            (p.DEFERRAL_205, ""), (p.DEFERRAL_205, p.DEFERRAL_205 + p.DEFERRAL),
            (p.DEFERRAL_205, p.DEFERRAL_205 * 2), ("#report-184", "#report-185"),
            ('<a id="report-184"></a>', '<a id="report-184"></a>' * 2),
            (p.BASE_TAG, "v1.1.0-rc.38"), (p.BASE_ARCHIVE, "bad"), (p.BASE_SOURCE, "bad"),
            ("ASSever/", "other/"), ("**Публикация.**", "**Публикация.** /releases/tag/bad"),
        ):
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                p.release_step(current.replace(before, after), tags)
        for invalid in ({}, tags | {p.BASE_TAG: "d" * 40}):
            with self.assertRaises(ValueError):
                p.release_step(current, invalid)
        with self.assertRaises(ValueError):
            p.remote_tags(f"{p.BASE_SOURCE} refs/tags/{p.BASE_TAG}\n" * 2)
        source = "c" * 40
        env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF=p.WORKFLOW, GITHUB_SHA=source, REVIEWED=source,
                   CANDIDATE="1.1.0-rc.50", ACCEPTED="")
        self.assertEqual(p.validate_request(env, source, p.release_step(example(195), tags), tags), "")
        for version in [p.CYCLE, "1.1.0-rc.49", "1.1.0-rc.51"]:
            with self.assertRaises(ValueError):
                p.validate_request(env | dict(CANDIDATE=version), source, 195, tags)
        with self.assertRaises(ValueError):
            p.validate_notes(env["CANDIDATE"], 195, "# Debian Router 1.1.0-rc.49 · Шаг 194\n", b"", "")

    def test_third_window(self):
        from scripts import release_policy as p

        titles, make = self.extended_journal()
        tags = {p.BASE_TAG: p.BASE_SOURCE, "v1.1.0-rc.60": "a" * 40}
        for n in range(206, 216):
            candidate = make(n, p.DEFERRAL_215)
            self.assertEqual(p.next_step(candidate)[1][:2], ("184", "b5-pending"))
            self.assertEqual(p.release_step(candidate, tags), n)
            planned = candidate.replace(f"| {n} | b5-pending", f"| {n} | planned")
            self.assertEqual(p.deferred_candidate(planned)[:2], (str(n), "planned"))
            for invalid in [planned, make(n, p.DEFERRAL_205), make(n, p.DEFERRAL)]:
                with self.assertRaises(ValueError):
                    p.release_step(invalid, tags)

        end = make(216, p.DEFERRAL_215)
        finished = end.replace("| 216 | b5-pending", "| 216 | planned")
        self.assertIsNone(p.deferred_candidate(finished))
        for invalid in [finished, end, make(220, p.DEFERRAL_215), make(205, p.DEFERRAL_215)]:
            with self.assertRaises(ValueError):
                p.release_step(invalid, tags)
        self.assertEqual(p.release_step(end.replace("| 184 | b5-pending", "| 184 | verified")), 216)

        current = make(212, p.DEFERRAL_215)
        for before, after in (
            ("| 183 | verified", "| 183 | planned"), ("| 185 | verified", "| 185 | b5-pending"),
            ("| 205 | verified", "| 205 | planned"), ("| 206 | verified", "| 206 | planned"),
            ("| 213 | planned", "| 213 | b5-pending"), ("| 216 | planned", "| 216 | verified"),
            ("| 220 |", "truncated"), ("| 212 |", "| 211 |"), ("| 212 | b5-pending", "| 212 | pending"),
            (titles["215"], "Other"), ("#step-206", "#step-207"), ("#report-184", "#report-185"),
            (p.DEFERRAL_215, p.DEFERRAL_215 + p.DEFERRAL_205), (p.DEFERRAL_215, ""),
            (p.BASE_TAG, "v1.1.0-rc.60"), (p.BASE_ARCHIVE, "bad"), (p.BASE_SOURCE, "bad"),
            ("**Публикация.**", "**Публикация.** /releases/tag/bad"),
        ):
            with self.subTest(before=before), self.assertRaises(ValueError):
                p.release_step(current.replace(before, after), tags)
        for invalid in ({}, tags | {p.BASE_TAG: "d" * 40}):
            with self.assertRaises(ValueError):
                p.release_step(current, invalid)
        source = "c" * 40
        env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF=p.WORKFLOW, GITHUB_SHA=source, REVIEWED=source,
                   CANDIDATE="1.1.0-rc.61", ACCEPTED="")
        self.assertEqual(p.validate_request(env, source, 206, tags), "")
        for version in [p.CYCLE, "1.1.0-rc.60", "1.1.0-rc.62"]:
            with self.assertRaises(ValueError):
                p.validate_request(env | dict(CANDIDATE=version), source, 215, tags)
        with self.assertRaises(ValueError):
            p.validate_notes(env["CANDIDATE"], 206, "# Debian Router 1.1.0-rc.60 · Шаг 205\n", b"", "")

    def test_ui_window_is_bounded_and_preserves_the_numeric_selector(self):
        from scripts import release_policy as p

        _, example = self.extended_journal()
        numeric = example(216, p.DEFERRAL_215).replace("| 216 | b5-pending", "| 216 | planned")
        cards = re.findall(r"^### (UI-\d\d)\. (.+)$", Path("docs/roadmap-ui.md").read_text(), re.M)
        tags = {p.BASE_TAG: p.BASE_SOURCE, p.UI_BASE_TAG: p.UI_BASE_SOURCE}

        def candidate(index):
            rows = [numeric, '<a id="ui-series"></a>', '## UI', p.UI_WINDOW]
            for n, (key, title) in enumerate(cards, 1):
                status = "verified" if n < index else "b5-pending" if n == index else "planned"
                rows.append(f"| {key} | {status} | {title} | [Карточка {key}](roadmap-ui.md#{key.lower()}) |")
            return "\n".join(rows)

        for n in range(1, 25):
            journal = candidate(n)
            self.assertEqual(p.next_step(journal)[1][:2], ("184", "b5-pending"))
            self.assertEqual(p.release_step(journal, tags), f"UI-{n:02}")
            with self.assertRaises(ValueError):
                p.release_step(journal.replace(f"| UI-{n:02} | b5-pending", f"| UI-{n:02} | planned"), tags)
        valid = candidate(2)
        for before, after in [
            (p.UI_WINDOW, ""), (p.UI_WINDOW, p.UI_WINDOW * 2), (p.DEFERRAL_215, p.DEFERRAL_205),
            ("| 215 | verified", "| 215 | planned"), ("| 216 | planned", "| 216 | b5-pending"),
            ("| UI-01 | verified", "| UI-01 | planned"), ("| UI-03 | planned", "| UI-03 | verified"),
            ("| UI-03 | planned", "| UI-03 | b5-pending"), ("| UI-48 |", "| UI-49 |"),
            ("#ui-01", "#ui-02"), ("| UI-04 |", "| UI-05 |"), (p.BASE_ARCHIVE, "bad"),
        ]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                p.release_step(valid.replace(before, after), tags)
        for invalid in [candidate(25), candidate(48), valid + "\n" + valid.splitlines()[-1]]:
            with self.assertRaises(ValueError):
                p.release_step(invalid, tags)
        for tag in tags:
            with self.assertRaises(ValueError):
                p.release_step(valid, tags | {tag: "0" * 40})

    def test_ui_continuation_requires_closed_first_window(self):
        from scripts import release_policy as p

        _, example = self.extended_journal()
        numeric = example(216, p.DEFERRAL_215).replace("| 216 | b5-pending", "| 216 | planned")
        cards = re.findall(r"^### (UI-\d\d)\. (.+)$", Path("docs/roadmap-ui.md").read_text(), re.M)
        tags = {p.BASE_TAG: p.BASE_SOURCE, p.UI_BASE_TAG: p.UI_BASE_SOURCE, p.UI_24_TAG: p.UI_24_SOURCE}

        def candidate(index):
            rows = [numeric, '<a id="ui-series"></a>', '## UI', p.UI_WINDOW, p.UI_CONTINUATION]
            for n, (key, title) in enumerate(cards, 1):
                status = "verified" if n < index else "b5-pending" if n == index else "planned"
                evidence = f" [Протокол](#report-{key.lower()})" if n < index else ""
                rows.append(f"| {key} | {status} | {title} | [Карточка {key}](roadmap-ui.md#{key.lower()}){evidence} |")
            rows.extend(f'<a id="report-ui-{n:02}"></a>' for n in range(1, 25))
            rows.append(f"**Публикация.** [{p.UI_24_TAG}](https://github.com/ASSever/debian-router-b5-2840/"
                        f"releases/tag/{p.UI_24_TAG}), `{p.UI_24_SOURCE}`, `{p.UI_24_ARCHIVE}`")
            return "\n".join(rows)

        for index in range(25, 49):
            journal = candidate(index)
            self.assertEqual(p.next_step(journal)[1][:2], ("184", "b5-pending"))
            self.assertEqual(p.release_step(journal, tags), f"UI-{index}")
            with self.assertRaises(ValueError):
                p.release_step(journal.replace(f"| UI-{index} | b5-pending", f"| UI-{index} | planned"), tags)
        valid = candidate(25)
        for index in range(1, 25):
            for status in ("b5-pending", "planned"):
                with self.assertRaises(ValueError):
                    p.ui_candidate(valid.replace(f"| UI-{index:02} | verified", f"| UI-{index:02} | {status}"))
        for before, after in [
            (p.UI_CONTINUATION, ""), (p.UI_CONTINUATION, p.UI_CONTINUATION * 2), (p.UI_WINDOW, ""),
            (p.UI_24_ARCHIVE, "bad"), (p.UI_24_SOURCE, "bad"), (p.UI_24_TAG, p.UI_BASE_TAG),
            ("#report-ui-10", "#report-ui-09"), ('id="report-ui-01"', 'id="report-ui-02"'),
            ("| 216 | planned", "| 216 | b5-pending"), ("| UI-27 | planned", "| UI-27 | verified"),
            ("| UI-26 | planned", "| UI-26 | b5-pending"), ("| UI-48 |", "| UI-49 |"),
        ]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                p.release_step(valid.replace(before, after), tags)
        for tag in tags:
            for changed in (tags | {tag: "0" * 40}, {k: v for k, v in tags.items() if k != tag}):
                with self.assertRaises(ValueError):
                    p.release_step(valid, changed)
        self.assertIsNone(p.ui_candidate(candidate(49), tags))
        with self.assertRaises(ValueError):
            p.release_step(candidate(49), tags)

    def test_release_channel(self):
        from scripts.release_policy import WORKFLOW, validate_request

        head = "a" * 40
        env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF=WORKFLOW, GITHUB_SHA=head, REVIEWED=head,
                   CANDIDATE="1.1.0-rc.1", ACCEPTED="")
        self.assertEqual(validate_request(env, head, 149, {"v1.0.0"}), "")
        for change in (
            dict(GITHUB_REF="refs/heads/other"), dict(GITHUB_EVENT_NAME="push"),
            dict(GITHUB_WORKFLOW_REF=WORKFLOW.replace("release.yml", "other.yml")),
            dict(REVIEWED="b" * 40), dict(GITHUB_SHA="b" * 40), dict(ACCEPTED="b" * 64),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_request(env | change, head, 149, set())
        for version in ("1.0.0", "1.1.0", "1.1.0-rc.01", "1.1.0-rc.2", "1.1.0-rc.1\n", "latest"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                validate_request(env | dict(CANDIDATE=version), head, 149, set())
        for reused in ("v1.1.0-rc.1", "v1.1.0-rc.9", "v1.1.0"):
            with self.subTest(tag=reused), self.assertRaises(ValueError):
                validate_request(env, head, 149, {reused})
        tags = {"v1.1.0-rc.9", "v1.1.0-rc.2"}
        self.assertEqual(validate_request(env | dict(CANDIDATE="1.1.0-rc.10"), head, 219, tags), "")
        stable = env | dict(CANDIDATE="1.1.0", ACCEPTED="b" * 64)
        self.assertEqual(validate_request(stable, head, 220, tags), "1.1.0-rc.9")
        for invalid in ("", "b" * 63, "g" * 64):
            with self.assertRaises(ValueError):
                validate_request(stable | dict(ACCEPTED=invalid), head, 220, tags)

    def test_final_promotion_requires_recorded_candidate_and_documentation_only_diff(self):
        from scripts.release_policy import validate_promotion

        source, digest = "a" * 40, "b" * 64
        journal = f"| 219 | verified | RC | v1.1.0-rc.10 {source} {digest} |"
        rows = [f"| {n:02d} | verified | Title | Result |" for n in range(1, 219)]
        candidate = "\n".join(rows + ["| 219 | b5-pending | RC | Result |"])
        args = journal, "1.1.0-rc.10", source, digest, candidate
        validate_promotion(*args, ["docs/roadmap.md"])
        with self.assertRaises(ValueError):
            validate_promotion(*args, ["install.sh"])
        with self.assertRaises(ValueError):
            validate_promotion(*args, ["backend/go.mod"])
        for evidence in (source, digest, "v1.1.0-rc.10"):
            with self.assertRaises(ValueError):
                validate_promotion(journal.replace(evidence, ""), *args[1:], [])

    def test_release_instructions(self):
        from scripts.release_policy import validate_notes

        installer = Path("install.sh").read_bytes()
        readme = Path("README.md").read_text()
        notes = Path("docs/release-next.md").read_text()
        title = re.fullmatch(r"# Debian Router (\S+) · Шаг (\d+|UI-\d{2})", notes.splitlines()[0])
        self.assertIsNotNone(title)
        version, step = title.groups()
        validate_notes(version, step, notes, installer, readme)
        with self.assertRaises(ValueError):
            validate_notes(version, step, notes, installer + b"x", readme)
        with self.assertRaises(ValueError):
            validate_notes(version, step, notes.replace("--install-version", "--check"), installer, readme)

    def test_package_comparison(self):
        from scripts.compare_release import compare

        def build(version, data=b"site", mode=0o644, extra=None):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                files = [("VERSION", (version + "\n").encode()), ("web/index.html", data)]
                if extra:
                    files.append((extra, b""))
                for name, body in files:
                    entry = tarfile.TarInfo(f"debian-router-b5-2840-{version}/{name}")
                    entry.size, entry.mode = len(body), mode
                    archive.addfile(entry, io.BytesIO(body))
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as work:
            old, new = Path(work, "rc"), Path(work, "stable")
            old.write_bytes(build("1.0.0-rc.2"))
            args = old, "1.0.0-rc.2", new, "1.0.0"
            new.write_bytes(build("1.0.0"))
            compare(*args)
            for change in (dict(data=b"other"), dict(mode=0o755), dict(extra="VERSION"),
                           dict(extra="../escape"), dict(extra="new")):
                new.write_bytes(build("1.0.0", **change))
                with self.assertRaises(ValueError):
                    compare(*args)

    def test_order(self):
        source = Path("install.sh").read_text()
        start = source.index("check_release_order()")
        policy = source[start:source.index("vendor_asset()", start)]
        policy = policy.replace("/opt/debian-router-b5-2840/current", '"$PWD"')
        with tempfile.TemporaryDirectory() as work:
            for current, candidate, expected in [
                ("136", "137", 0), ("137", "137", 0),
                ("138", "137", 5), ("136", "135", 5),
            ]:
                for run in (146, 147, 148):
                    Path(work, "VERSION").write_text(f"0.1.0-step{current}-20261221-1506-r{run}\n")
                    script = 'release_error() { exit 5; }\n' + policy + (
                        f'package_version=0.1.0-step{candidate}-20261221-1506-r147\n'
                        'check_release_order\n'
                    )
                    result = subprocess.run(["sh", "-ec", script], cwd=work, check=False)
                    denied = run > 147 or (run == 147 and current != candidate)
                    self.assertEqual(result.returncode, 5 if denied else expected)

    @unittest.skipUnless(shutil.which("dpkg"), "Debian version ordering")
    def test_release_candidates(self):
        source = Path("install.sh").read_text()
        policy = source[source.index("check_release_order()"):source.index("vendor_asset()")]
        policy = policy.replace("/opt/debian-router-b5-2840/current", '"$PWD"')
        with tempfile.TemporaryDirectory() as work:
            versions = ["0.1.0-step146-20261225-1846-r162", "1.0.0-rc.1",
                        "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0", "1.0.1", "1.0.10",
                        "1.1.0-rc.1", "1.1.0-rc.9", "1.1.0-rc.10", "1.1.0"]
            for i, current in enumerate(versions):
                Path(work, "VERSION").write_text(current + "\n")
                for j, candidate in enumerate(versions):
                    script = 'release_error() { exit 5; }\n' + policy + (
                        f'package_version={candidate}\ncheck_release_order\n')
                    result = subprocess.run(["sh", "-ec", script], cwd=work, check=False)
                    self.assertEqual(result.returncode, 5 if i > j else 0, (current, candidate))

    def test_containers_are_part_of_the_guarded_release(self):
        install = Path("install.sh").read_text()
        order = ["containers stage ", 'guard protect "$release_dir"', 'containers apply ',
                 'containers validate', 'guard commit "$release_dir"', 'containers commit',
                 'Docker Engine and Portainer CE ready.']
        offsets = [install.index(s) for s in order]
        self.assertEqual(offsets, sorted(offsets))
        self.assertIn('containers abort', install)
        for script in ("install.sh", "scripts/package.sh"):
            self.assertIn('"$package/containers.py"', Path(script).read_text())


@unittest.skipUnless(sys.platform == "linux", "Debian worker uses Unix accounts and flock")
class ContainerWorkerTests(unittest.TestCase):
    def setUp(self):
        self.worker = runpy.run_path("scripts/containers.py")["main"].__globals__

    def test_bad_image_is_rejected_before_unpack(self):
        with tempfile.TemporaryDirectory() as root:
            work, offline = Path(root) / "work", Path(root) / "offline"
            work.mkdir()
            (offline / "portainer").mkdir(parents=True)
            (offline / "portainer" / self.worker["INDEX"]).write_bytes(b"corrupt")
            with self.assertRaisesRegex(self.worker["Stop"], "digest mismatch"):
                self.worker["stage_image"](work, offline)
            self.assertFalse((work / "image.tar").exists())

    def test_changes_to_package_plan_are_rejected(self):
        names = ["docker.io", "docker-cli", "containerd"]
        expected = "".join(f"Inst {name} (1 test)\n" for name in names)
        for extra in ["Inst other (1 test)\n", "Inst docker.io (2 test)\n"]:
            with patch.dict(self.worker, run=lambda *a, **k: expected + extra):
                with self.assertRaisesRegex(self.worker["Stop"], "plan changed"):
                    self.worker["verify_plan"]({}, [], names)

    def test_verified_local_plan_excludes_matching_network_candidates(self):
        names = ["runc", "containerd", "docker.io", "docker-cli"]
        files = ["/staged/" + name + ".deb" for name in names]

        def simulate(*args, env):
            self.assertEqual(args[0], "apt-get")
            self.assertIn("-s", args)
            self.assertIn("--no-download", args)
            self.assertIn("--no-remove", args)
            self.assertIn("Dir::Etc::sourcelist=/dev/null", args)
            self.assertEqual(list(args[args.index("install") + 1:]), files)
            self.assertEqual(env["APT_CONFIG"], "isolated")
            return "".join(f"Inst {name} (1 local-deb)\n" for name in names)

        with patch.dict(self.worker, run=simulate):
            self.worker["verify_plan"]({"APT_CONFIG": "isolated"}, files, names)

    def test_repeat_preserves_return_point(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            pending, last = directory / "pending", directory / "last"
            with patch.dict(self.worker, ROOT=directory, LAST=last, PENDING=pending, disarm=lambda: None):
                initial = dict(new=True, existing="", identity="first", version="1")
                self.worker["save"](pending, initial)
                self.worker["commit"]()
                again = dict(new=False, existing="first", identity="first", version="1")
                self.worker["save"](pending, again)
                self.worker["commit"]()
                self.assertEqual(self.worker["read"](last), initial)
                self.assertFalse(pending.exists())
                again["version"] = "2"
                self.worker["save"](pending, again)
                self.worker["commit"]()
                self.assertEqual(self.worker["read"](last), again)

    def test_return_cannot_cross_a_pending_generation(self):
        with tempfile.TemporaryDirectory() as root:
            pending = Path(root) / "pending"
            self.worker["save"](pending, {"version": "2"})
            with patch.dict(self.worker, PENDING=pending, LOCK=Path(root) / "lock",
                            run=lambda *a: "amd64"), patch("os.geteuid", return_value=0), \
                    patch.object(Path, "read_text", autospec=True, side_effect=lambda p:
                                 'VERSION_ID="13"\nID=debian' if str(p) == "/etc/os-release"
                                 else p.read_bytes().decode()), \
                    patch.object(sys, "argv", ["worker", "return", "1"]), patch("os.open", return_value=9), \
                    patch("fcntl.flock"):
                with self.assertRaisesRegex(self.worker["Stop"], "Different pending"):
                    self.worker["main"]()
                self.assertTrue(pending.exists())
