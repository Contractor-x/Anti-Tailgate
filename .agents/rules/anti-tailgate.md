---
trigger: model_decision
description: Apply this rule when the user suspects Tailgate/EtherHiding malware, a poisoned git repository, suspicious editor auto-tasks, or JavaScript hidden after long whitespace runs, or asks to check or clean a repo for malware.
---

# Anti-Tailgate

Follow the contract in `AGENTS.md` at the repository root. In short: scan read-only first (`python3 anti_tailgate.py scan <path>`), list affected repositories with `python3 anti_tailgate.py repos <parent>`, never use `--apply`, `--delete` or `--yes` without explicit approval, verify after an approved change, and always relay the NEXT STEPS block. Never rotate credentials or rewrite repos you do not own from this session.
