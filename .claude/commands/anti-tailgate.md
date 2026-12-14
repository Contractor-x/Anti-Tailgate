Check for the Tailgate / EtherHiding loader using the Anti-Tailgate tool in this repository.

$ARGUMENTS

Follow this contract:

1. Use the path from the arguments if given, otherwise the current directory.
2. Run `python3 anti_tailgate.py scan <path>` first — it is read-only. Report the findings.
3. Run `python3 anti_tailgate.py repos <parent-path>` and list the affected repositories with their remote URLs and bad PR refs.
4. Do **not** use `--apply`, `--delete` or `--yes` unless the user explicitly asks for cleanup.
5. After any approved cleanup, run `python3 anti_tailgate.py verify <path>`.
6. Always explain the NEXT STEPS block. Credentials must be rotated from a clean device — never attempt that here.
