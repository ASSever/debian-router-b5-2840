import re
import subprocess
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

    def test_defer_rs232_preserves_earlier_pending_work(self):
        rows = roadmap_rows(51)
        rows[41] = rows[41].replace("verified", "b5-pending")
        rows[50] = rows[50].replace("verified", "planned")
        markdown = "\n".join(rows)
        self.assertEqual(next_step(markdown)[1][:2], ("42", "b5-pending"))
        self.assertEqual(next_step(markdown, defer_rs232=True)[1][:2], ("51", "planned"))
        rows[40] = rows[40].replace("verified", "planned")
        self.assertEqual(next_step("\n".join(rows), defer_rs232=True)[1][0], "41")

    def test_step_127_needs_its_own_exception(self):
        rows = roadmap_rows(128)
        rows[41] = rows[41].replace("verified", "b5-pending")
        rows[126] = "| 127 | planned | RS232: test | Acceptance |"
        rows[127] = rows[127].replace("verified", "planned")
        def select():
            return next_step("\n".join(rows), defer_rs232=True)[1][0]

        self.assertEqual(select(), "127")
        rows[126] = rows[126].replace("Acceptance", "Постоянно отложен владельцем.")
        self.assertEqual(select(), "128")
        rows[126] = rows[126].replace("planned", "b5-pending")
        self.assertEqual(select(), "127")

    def test_deferral_requires_pending_rs232(self):
        with self.assertRaisesRegex(ValueError, "requires step 42 to be b5-pending"):
            next_step("\n".join(roadmap_rows(50)), defer_rs232=True)

    def test_cli_reports_deferral_even_when_no_other_steps_remain(self):
        rows = roadmap_rows(50)
        rows[41] = rows[41].replace("verified", "b5-pending")
        result = subprocess.run(
            [sys.executable, "-X", "utf8", str(SCRIPTS / "next_step.py"), "-", "--defer-rs232"],
            input="\n".join(rows),
            encoding="utf-8",
            capture_output=True,
            check=True,
        )
        self.assertIn("Deferred: 42 [b5-pending]", result.stdout)
        self.assertIn("No other unfinished roadmap steps.", result.stdout)

    def test_backup_wan_requires_explicit_pending_exception(self):
        rows = roadmap_rows(96)
        for i in (41, 94):
            rows[i] = rows[i].replace("verified", "b5-pending")
        rows[95] = rows[95].replace("verified", "planned")
        def select(wan=True):
            return next_step("\n".join(rows), defer_rs232=True, defer_backup_wan=wan)[1][0]

        self.assertEqual(select(False), "95")
        self.assertEqual(select(), "96")
        rows[93] = rows[93].replace("verified", "b5-pending")
        self.assertEqual(select(), "94")
        rows[94] = rows[94].replace("b5-pending", "planned")
        with self.assertRaisesRegex(ValueError, "requires step 95"):
            select()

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
