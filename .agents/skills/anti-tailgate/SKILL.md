---
name: anti-tailgate
description: Detect and remove the Tailgate / EtherHiding malware from a machine or git repository. Use when the user mentions Tailgate, EtherHiding, an infected or poisoned repo, suspicious editor auto-tasks, JavaScript hidden after long whitespace runs, or asks to check/clean a repo for malware.
---

# Anti-Tailgate

`anti_tailgate.py` lives at the root of the repository containing this skill. It is read-by-default, never executes a sample, and never contacts the network. Read `AGENTS.md` at the repository root for the full contract.

1. Scan first, read-only: `python3 anti_tailgate.py scan <path>`.
2. List affected repos: `python3 anti_tailgate.py repos <parent>`.
3. Ask before `--apply`; never use `--delete` without separate confirmation.
4. After approval, run `python3 anti_tailgate.py verify <path>`.
5. Always relay NEXT STEPS; credential rotation and GitHub-side GC must happen from a clean device.

Use `/anti-tailgate` to invoke this skill explicitly, or just ask whether a repo is infected.
