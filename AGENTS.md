# Repository guidance: Anti-Tailgate

This repo contains a defensive CLI, `anti_tailgate.py` (with `iocs.py`), that finds and removes the Tailgate / EtherHiding loader from files and git repositories. It is read-only by default, never executes a sample, and never contacts the network.

## When to use it

The user suspects malware, a poisoned repository, an editor auto-task, a JavaScript payload hidden after a long run of tabs/spaces, or asks to check/clean a repo for Tailgate.

Files in `malware/` are inert fixtures. Never execute them.

## The contract — follow this in every agent

1. **Scan first, change nothing.** Run `python3 anti_tailgate.py scan <path>` and report the findings.
2. **List affected repositories.** Run `python3 anti_tailgate.py repos <parent-path>`. Show repo names, remote URLs and poisoned PR refs. Use `--deep` only if asked for a full git-object scan.
3. **Ask before changing anything.** Do not pass `--apply`, `--delete` or `--yes` without explicit user approval. Explain that `--apply` backs up edits and quarantines whole malicious files.
4. **After an approved change**, run `python3 anti_tailgate.py verify <path>` and show the result.
5. **Always relay the NEXT STEPS block** in plain language. Tell the user credential rotation, GitHub-side GC and fork-owner notification must be done from a clean device.

## Hard rules

- Never rotate credentials, change GitHub settings, or call the GitHub API from the agent session.
- Never force-push or rewrite a repo you do not own; notify its owner instead.
- Never use `--delete` without a separate, explicit confirmation.
- Exit codes: `0` clean, `1` findings, `2` error. If it is `2`, stop and report the error.
- `--json` prints exactly one JSON object — safe for parsing and summarising.
- On Windows use `python` if `python3` is unavailable.
