# Security policy and scope

## Supported use

Anti-Tailgate is a defensive tool for machines and repositories you own, or that you are explicitly authorised to clean. It reads files and local git objects, removes known loader artefacts, and installs a commit guard. It does not execute samples, contact the network, or modify third-party repositories.

## What it cannot do

- Revoke stolen GitHub tokens, SSH keys or CI secrets. Do that from a clean device.
- Delete objects from GitHub's servers. Local `git gc` only affects your clone; ask GitHub Support to garbage-collect affected repositories and delete poisoned PR branches.
- Guarantee safety if the loader was executed and stole credentials. Treat that machine as compromised.

Run `python3 anti_tailgate.py advisories` for the full manual checklist.

## Reporting a vulnerability

If you find a flaw in this tool (for example, a cleaning bug that damages legitimate files, or a detection bypass), please open a private security advisory in this repository rather than a public issue. Include the version (`python3 anti_tailgate.py --version`), the platform, a minimal reproduction and the expected versus actual behaviour.

Do **not** include live malware samples or stolen credentials in a report.

## Handling the sample

The `malware/` directory is intentionally excluded from the published repository. Keep it local, never execute it, and share it only through private incident-response channels.
