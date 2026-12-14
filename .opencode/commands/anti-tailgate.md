Check $ARGUMENTS for the Tailgate / EtherHiding loader using the Anti-Tailgate CLI in this repository. If no path was given, use the current directory.

Follow the contract in AGENTS.md:
1. Run `python3 anti_tailgate.py scan <path>` (read-only) and report findings.
2. Run `python3 anti_tailgate.py repos <parent-path>` and list affected repos with remote URLs and bad PR refs.
3. Do not use `--apply`, `--delete` or `--yes` unless the user explicitly asks.
4. After approved cleanup, run `python3 anti_tailgate.py verify <path>`.
5. Always explain the NEXT STEPS block. Credentials must be rotated from a clean device — never attempt that here.
