"""Show the owner's separate UI window without advancing the V2 roadmap."""
from release_policy import JOURNAL, ROOT, UI_CONTINUATION, ui_candidate


if __name__ == "__main__":
    try:
        journal = (ROOT / JOURNAL).read_text(encoding="utf-8")
        candidate = ui_candidate(journal)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Invalid UI register: {error}") from error
    if candidate is None:
        boundary = "216" if UI_CONTINUATION in journal else "UI-25"
        print(f"UI window complete. Stop before {boundary}.")
    else:
        key, status, title, criterion = candidate
        print(f"Next: {key} [{status}] {title}\nAcceptance: {criterion}")
