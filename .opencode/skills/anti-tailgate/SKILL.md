---
name: anti-tailgate
description: Detect and remove the Tailgate / EtherHiding malware from a machine or git repository. Use when the user mentions Tailgate, EtherHiding, an infected or poisoned repo, suspicious editor auto-tasks, JavaScript hidden after long whitespace runs, or asks to check/clean a repo for malware.
---

# Anti-Tailgate

`anti_tailgate.py` lives at the root of the repository containing this skill. It is read-by-default, never executes a sample, and never contacts the network. The full contract is in `AGENTS.md` at the repository root — read and follow it.

## Safe contract (short form)

1. Scan first, read-only: `python3 anti_tailgate.py scan <path>`. Report findings; change nothing.
2. Affected repos: `python3 anti_tailgate.py repos <parent>`. Show remote URLs and poisoned PR refs.
3. Never pass `--apply`, `--delete` or `--yes` without explicit user approval.
4. After an approved change: `python3 anti_tailgate.py verify <path>`.
5. Always relay the NEXT STEPS block. Tell the user credential rotation and GitHub Support GC must be done from a clean device.

## Hard rules

No credential rotation, no GitHub writes, no force-push, no rewriting repos you do not own. Exit `0` clean, `1` findings, `2` error. `--json` returns one JSON object. On Windows use `python` if `python3` is unavailable.
