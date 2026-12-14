---
name: anti-tailgate
description: Detect and remove the Tailgate / EtherHiding malware from a machine or git repository. Use when the user mentions Tailgate, EtherHiding, an infected or poisoned repo, suspicious editor auto-tasks, JavaScript hidden after long whitespace runs, or asks to check/clean a repo for malware.
---

# Anti-Tailgate

`anti_tailgate.py` lives at the root of the repository containing this skill. It is a read-by-default CLI: it never executes a sample and never contacts the network.

## Safe contract

1. **Scan first, read-only.** Run `python3 anti_tailgate.py scan <path>`. Report what it found and where. Change nothing.
2. **Identify affected repositories.** Run `python3 anti_tailgate.py repos <parent-path>`; show the affected repos with their remote URLs and poisoned PR refs. Use `--deep` only if the user asks for a full git-object scan.
3. **Get approval before changing anything.** Never pass `--apply`, `--delete` or `--yes` unless the user explicitly confirms. Explain that `--apply` backs up edits and quarantines whole malicious files.
4. **After an approved change**, run `python3 anti_tailgate.py verify <path>` and show the result.
5. **Always finish with the NEXT STEPS block** in plain language. Re-run `python3 anti_tailgate.py advisories` if the full checklist is needed.

## Hard rules

- Never rotate credentials, edit GitHub settings, or contact GitHub from the agent session. Tell the user to do that from a clean device.
- Never rewrite or force-push repositories you do not own; notify their owners instead.
- Never use `--delete` without an explicit, separate confirmation.
- If the tool exits `2`, stop and report the error. Exit `1` means indicators were found; `0` means clean.

## Machine-readable mode

`--json` prints one JSON object with the findings and affected repositories. Use it for summaries, but still relay the human NEXT STEPS to the user.

On Windows use `python` if `python3` is unavailable.
