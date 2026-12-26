---
name: roadmap-step
description: Select or resume the next Debian Router B5-2840 roadmap increment, with its acceptance criterion and B5 verification status.
---

# Select a roadmap step

1. Check the worktree and compare the local revision with GitHub's main. Resolve which revision represents the current project before using its roadmap. If main has advanced, inspect the updated roadmap at the fetched revision or in an up-to-date checkout.
2. From the repository root run `python -X utf8 .agents/skills/roadmap-step/scripts/next_step.py`. To read a fetched roadmap without switching branches, pass its contents on standard input and use `-` as the path argument. If the script reports invalid rows or Python is unavailable, inspect the relevant roadmap rows directly.
3. Read only the requirements, documentation and private log entries relevant to that step. A `b5-pending` result directs attention to the outstanding release or device verification. Check the recorded release and evidence before deciding what remains.

Select the first unfinished row in `docs/roadmap.md`, the sole public journal for statuses, actions, results and limitations. Link supporting test reports there. Keep private details in `MINIPC_SETUP_LOG.txt`.

Keep the row `planned` until implementation lands in main. Use `b5-pending` through release and physical acceptance. Mark it `verified` only after recording acceptance on the physical B5. Record VM preflight separately.

Use the journal for steps 01–50, [V1](../../../docs/roadmap-v1.md) for 51–148 and [V2](../../../docs/roadmap-v2.md) for 149–220. Apply the corresponding G0–G8 and step criteria. Never edit the detailed plans or tick their checkboxes.

Steps 42, 95 and 127 are verified within their recorded limits. Use the selector without deferral flags. Check the physical evidence before claiming broader hardware support.
