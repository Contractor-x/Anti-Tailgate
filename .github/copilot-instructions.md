# Anti-Tailgate

When the user suspects Tailgate/EtherHiding malware or asks to check a repo for infection, follow the contract in `AGENTS.md` at the repository root:

1. Run `python3 anti_tailgate.py scan <path>` first — read-only.
2. Run `python3 anti_tailgate.py repos <parent>` and list affected repos, remotes and bad PR refs.
3. Never use `--apply`, `--delete` or `--yes` without explicit approval.
4. Verify after any approved change; always relay the NEXT STEPS block.

Never rotate credentials or modify third-party repositories from the chat session.
