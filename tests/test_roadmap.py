import re
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".agents" / "skills" / "roadmap-step" / "scripts"
sys.path.insert(0, str(SCRIPTS))
from next_step import next_step


def roadmap_rows(count):
    return [
        f"| {step:02d} | verified | Step {step} | Acceptance |"
        for step in range(1, count + 1)
    ]


class NextStepTests(unittest.TestCase):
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
        detailed = (ROOT / "docs" / "roadmap-v1.md").read_text(encoding="utf-8")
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
