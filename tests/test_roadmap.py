import hashlib
import re
import stat
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".agents" / "skills" / "roadmap-step" / "scripts"
sys.path.insert(0, str(SCRIPTS))
from next_step import STEP_ROW, next_step


def roadmap_rows(count):
    return [
        f"| {step:02d} | verified | Step {step} | Acceptance |"
        for step in range(1, count + 1)
    ]


PLAN_HASHES = {
    "v1": "08ef957ec088c378bad42032cefbed6db751c3a0cdb188c78866f894b7f5b836",
    "v2": "c9ba322c11cc3356be7a07e8e9d4e0a9d7b003d08a0291ae6732e3b27dcbc7ae",
}
RESULT = "**Результат отдельного выпуска** · "


def plan_bytes(version):
    path = ROOT / "docs" / f"roadmap-{version}.md"
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Expected a regular file at {path}")
    return path.read_bytes()


def outside_code(markdown):
    """Exclude fenced examples from the registry and card checks."""
    fence = None
    for line in markdown.splitlines():
        if fence:
            marker = line.strip()
            if marker.startswith(fence) and not marker.strip(fence[0]):
                fence = None
        elif match := re.match(r"^ {0,3}(`{3,}|~{3,})", line):
            fence = match[1]
        else:
            yield line


def validate_v2(plan, journal):
    lines = list(outside_code(plan))
    start = lines.index("## 4. Реестр этапов")
    cards = lines.index("## 5. Подробные технические задания", start + 1)
    registry = "\n".join(lines[start + 1:cards])
    entries = re.findall(r"^- \[(\d+)\. (.+)\]\(#step-(\d+)\)$", registry, re.M)
    if [number for number, _, _ in entries] != [str(n) for n in range(149, 221)]:
        raise ValueError("Invalid V2 registry sequence")

    anchors = [i for i, line in enumerate(lines) if line.startswith('<a id="step-')]
    headings = [line for line in lines if line.startswith("### Шаг ")]
    if len(anchors) != len(entries) or len(headings) != len(entries) or anchors[0] <= cards:
        raise ValueError("Invalid V2 card count or location")

    next_step(journal)
    rows = [match.groups() for line in outside_code(journal) if (match := STEP_ROW.fullmatch(line))]
    if len(rows) != 220:
        raise ValueError("Expected 220 journal rows")

    anchors.append(len(lines))
    for index, (number, title, target) in enumerate(entries):
        card = lines[anchors[index]:anchors[index + 1]]
        heading = f"### Шаг {number}. {title}"
        if number != target or card[0] != f'<a id="step-{number}"></a>' or heading not in card:
            raise ValueError(f"Incorrect V2 card for step {number}")
        result, = [line.removeprefix(RESULT) for line in card if line.startswith(RESULT)]
        step, status, recorded, criterion = (cell.strip() for cell in rows[int(number) - 1])
        link = f"[Критерии шага {number}](roadmap-v2.md#step-{number})"
        if step != number or recorded != title or criterion.count(link) != 1:
            raise ValueError(f"Invalid V2 journal entry {number}")
        if status == "planned" and f"{link}. {result}" not in criterion:
            raise ValueError(f"Missing expected result for step {number}")


class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = plan_bytes("v2").decode("utf-8")
        cls.journal = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8")

    def test_frozen_plan_bytes(self):
        for version, expected in PLAN_HASHES.items():
            with self.subTest(version=version):
                self.assertEqual(hashlib.sha256(plan_bytes(version)).hexdigest(), expected)

    def test_v2_registry(self):
        validate_v2(self.plan, self.journal)

    def test_v2_accepts_recorded_evidence(self):
        row = next(line for line in self.journal.splitlines() if line.startswith("| 149 |"))
        for status in ("b5-pending", "verified"):
            updated = re.sub(r"^\| 149 \| [^|]+", f"| 149 | {status} ", row)
            updated = updated[:-1] + "Additional evidence. |"
            validate_v2(self.plan, self.journal.replace(row, updated))

    def test_v2_rejects_broken_cards(self):
        anchor = '<a id="step-149"></a>'
        for case, replacement in {
            "missing": "",
            "duplicate": anchor + "\n" + anchor,
            "example only": "~~~markdown\n" + anchor + "\n~~~",
        }.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                validate_v2(self.plan.replace(anchor, replacement), self.journal)
        with self.assertRaises(ValueError):
            validate_v2(self.plan.replace("### Шаг 149.", "### Шаг 149. New"), self.journal)

    def test_v2_rejects_invalid_journal(self):
        row = next(line for line in self.journal.splitlines() if line.startswith("| 220 |"))
        _, status, title, criterion = (cell.strip() for cell in STEP_ROW.fullmatch(row).groups())
        for case, replacement in {
            "gap": "",
            "duplicate": row + "\n" + row,
            "extra": row + "\n| 221 | planned | Extra | Result |",
            "status": row.replace(status, "done", 1),
            "title": row.replace(title, "Changed"),
            "link": row.replace("#step-220", "#step-219"),
            "empty criterion": row.replace(criterion, ""),
        }.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                validate_v2(self.plan, self.journal.replace(row, replacement))


class WorkstationTests(unittest.TestCase):
    def setUp(self):
        self.plan = (ROOT / "docs/roadmap-ui.md").read_text(encoding="utf-8")
        self.journal = (ROOT / "docs/roadmap.md").read_text(encoding="utf-8")

    def test_ui_register_and_sources(self):
        from scripts.release_policy import ui_candidate

        ui_candidate(self.journal)
        anchors = re.findall(r'^<a id="ui-(\d+)"></a>$', self.plan, re.M)
        self.assertEqual(anchors, [f"{i:02}" for i in range(1, 49)])
        for link in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", self.plan):
            if not link.startswith("https://"):
                self.assertTrue((ROOT / "docs" / link).is_file(), link)
        for card in self.plan.split('### UI-')[1:]:
            self.assertIn("Критерий и испытания", card)
            self.assertIn("Возврат.", card)

    def test_navigation_has_a_mobile_scenario_for_each_served_path(self):
        server = (ROOT / "backend/cmd/router-api/http_api.go").read_text()
        pages = server.split('mux.Handle("GET /{$}", ui)')[1].split('mux.Handle("GET "+path, ui)')[0]
        paths = ["/"] + re.findall(r'"(/[\w-]+)"', pages)
        self.assertEqual(len(set(paths)), 15)
        mobile = (ROOT / "frontend/e2e/mobileMatrix.ts").read_text()
        scenarios = re.findall(r'^  "(/[\w-]*)": \{', mobile, re.M)
        self.assertCountEqual(paths, scenarios)
        # registeredPages checks the rendered React links against the same cases.
        for path in paths:
            self.assertIn(f"| {path} |", self.plan)

    def test_api_inventory(self):
        directory = ROOT / "backend/cmd/router-api"
        sources = [f.read_text() for f in directory.glob("*.go") if not f.name.endswith("_test.go")]
        constants = dict(re.findall(r'const (\w+Route)\s*=\s*"([^"]+)"', "\n".join(sources)))
        actual = []
        for source in sources:
            actions = []
            for line in source.splitlines():
                if "for _, action := range []string{" in line:
                    actions = re.findall(r'"(\w+)"', line)
                match = re.search(r'mux\.Handle(?:Func)?\("(\w+) ([^"]*)"(?:\+(\w+))?,', line)
                if not match:
                    continue
                method, prefix, suffix = match.groups()
                if suffix == "path":  # UI document handler
                    continue
                endings = actions if suffix == "action" else [constants[suffix] if suffix else ""]
                for ending in endings:
                    if (prefix + ending).startswith("/api/"):
                        actual.append((method, prefix + ending))
        declared = []
        for path, methods in re.findall(r"^\| `(/api/[^ ]+)` \| (.+) \|$", self.plan, re.M):
            declared.extend((verb, path) for verb in re.findall(r"\[([A-Z]+)\]", methods))
        self.assertEqual(len(declared), len(set(declared)))
        self.assertCountEqual(actual, declared)


class NextStepTests(unittest.TestCase):
    def test_v2_selection_through_completion(self):
        rows = roadmap_rows(220)
        for index in range(148, 220):
            rows[index] = rows[index].replace("verified", "planned")
        for number in range(149, 221):
            with self.subTest(number=number):
                last, upcoming = next_step("\n".join(rows))
                self.assertEqual((last, upcoming[:2]), (str(number - 1), (str(number), "planned")))
                rows[number - 1] = rows[number - 1].replace("planned", "b5-pending")
                self.assertEqual(next_step("\n".join(rows))[1][:2], (str(number), "b5-pending"))
                rows[number - 1] = rows[number - 1].replace("b5-pending", "verified")
        self.assertEqual(next_step("\n".join(rows)), ("220", None))

    def test_historical_steps_and_three_digit_transition(self):
        rows = roadmap_rows(50)
        self.assertEqual(next_step("\n".join(rows)), ("50", None))
        rows = roadmap_rows(100)
        rows[-1] = rows[-1].replace("verified", "planned")
        last, upcoming = next_step("\n".join(rows))
        self.assertEqual(last, "99")
        self.assertEqual(upcoming[:2], ("100", "planned"))

    def test_rejects_invalid_rows(self):
        rows = roadmap_rows(100)
        invalid = {
            "gap": rows[:98] + rows[99:],
            "duplicate": rows[:99] + rows[98:],
            "status": [rows[0].replace("verified", "done")],
            "leading zero missing": [rows[0].replace("01", "1")],
            "extra zero": rows[:99] + [rows[-1].replace("100", "0100")],
        }
        for case, candidate in invalid.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                next_step("\n".join(candidate))

    def test_any_unfinished_step_blocks_release(self):
        for number in (42, 95, 127, 146, 147, 148):
            rows = roadmap_rows(148)
            rows[number-1] = rows[number-1].replace("verified", "b5-pending")
            self.assertEqual(next_step("\n".join(rows))[1][:2], (str(number), "b5-pending"))

    def test_public_registry_matches_the_detailed_plan(self):
        detailed = plan_bytes("v1").decode("utf-8")
        registry = detailed.split("## 4. Реестр этапов", 1)[1].split(
            "## 5. Подробные технические задания", 1
        )[0]
        entries = re.findall(r"^- \[(\d+)\. (.+)\]\(#step-(\d+)\)$", registry, re.M)
        self.assertEqual([int(step) for step, _, _ in entries], list(range(51, 149)))
        recorded = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8")
        rows = dict(re.findall(r"^\| (\d+) \| [^|]+ \| ([^|]+?) \|", recorded, re.M))
        for step, title, anchor in entries:
            with self.subTest(step=step):
                self.assertEqual(step, anchor)
                self.assertEqual(rows[step], title)
                self.assertIn(f'<a id="step-{anchor}"></a>', detailed)
        next_step(recorded)


if __name__ == "__main__":
    unittest.main()
