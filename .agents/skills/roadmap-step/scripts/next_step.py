import argparse
import re
import sys
from pathlib import Path


STATUSES = {"planned", "b5-pending", "verified"}
RS232_STEP = "42"
STEP_START = re.compile(r"^\|\s*\d+\s*\|")
STEP_ROW = re.compile(
    r"^\|\s*([0-9]+)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*(.+)\|\s*$"
)


def next_step(markdown, *, defer_rs232=False, defer_backup_wan=False):
    last_verified = None
    upcoming = None
    expected = 1
    deferred_rs232 = False
    deferred_wan = False

    for line_number, line in enumerate(markdown.splitlines(), start=1):
        if not STEP_START.match(line):
            continue
        row = STEP_ROW.fullmatch(line)
        if row is None:
            raise ValueError(f"line {line_number}: malformed roadmap row")
        step, status, title, criterion = (cell.strip() for cell in row.groups())
        if step != f"{expected:02d}":
            raise ValueError(f"line {line_number}: expected step {expected:02d}, got {step}")
        if status not in STATUSES or not title or not criterion:
            raise ValueError(f"line {line_number}: invalid status, title or criterion for step {step}")
        if status == "verified":
            last_verified = step
        elif defer_rs232 and step == RS232_STEP and status == "b5-pending":
            deferred_rs232 = True
        elif (defer_rs232 and step == "127" and status == "planned"
              and title.startswith("RS232:") and "Постоянно отложен владельцем." in criterion):
            pass
        elif defer_backup_wan and step == "95" and status == "b5-pending":
            deferred_wan = True
        elif upcoming is None:
            upcoming = (step, status, title, criterion)
        expected += 1

    if expected == 1:
        raise ValueError("no roadmap steps found")
    if defer_rs232 and not deferred_rs232:
        raise ValueError("--defer-rs232 requires step 42 to be b5-pending")
    if defer_backup_wan and not deferred_wan:
        raise ValueError("--defer-backup-wan requires step 95 to be b5-pending")
    return last_verified, upcoming


def main():
    parser = argparse.ArgumentParser(description="Show the first unfinished roadmap step.")
    parser.add_argument("roadmap", nargs="?", default="docs/roadmap.md", help="Markdown path or - for stdin")
    parser.add_argument(
        "--defer-rs232",
        action="store_true",
        help="With owner approval, defer pending step 42 and explicitly deferred RS232 step 127.",
    )
    parser.add_argument(
        "--defer-backup-wan", action="store_true",
        help="Defer only the owner-approved hardware acceptance of step 95.",
    )
    args = parser.parse_args()

    try:
        if args.roadmap == "-":
            markdown = sys.stdin.buffer.read().decode("utf-8-sig")
        else:
            markdown = Path(args.roadmap).read_text(encoding="utf-8-sig")
        last_verified, upcoming = next_step(
            markdown, defer_rs232=args.defer_rs232, defer_backup_wan=args.defer_backup_wan
        )
    except (OSError, ValueError) as error:
        parser.exit(2, f"{args.roadmap}: {error}\n")

    print(f"Last verified on B5: {last_verified or 'none'}")
    if args.defer_rs232:
        print("Deferred: 42 [b5-pending] RS232 (physical acceptance still required)")
        if any(line.startswith("| 127 | planned | RS232:") and "Постоянно отложен владельцем." in line
               for line in markdown.splitlines()):
            print("Deferred: 127 [planned] RS232 (owner exception, not verified)")
    if args.defer_backup_wan:
        print("Deferred: 95 [b5-pending] Backup WAN (physical acceptance still required)")
    if upcoming is None:
        if args.defer_rs232 or args.defer_backup_wan:
            print("No other unfinished roadmap steps.")
        else:
            print("All roadmap steps are verified.")
        return
    step, status, title, criterion = upcoming
    print(f"Next: {step} [{status}] {title}")
    print(f"Acceptance: {criterion}")


if __name__ == "__main__":
    main()
