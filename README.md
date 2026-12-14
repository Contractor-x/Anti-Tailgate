<!-- anti-tailgate: reference-data -->
# Anti-Tailgate

A single-file, cross-platform tool for the **Tailgate / EtherHiding** loader described in `Report/Operation_Tailgate_Report.pdf`. Python 3.8+, standard library only — Linux, macOS and Windows. It never executes a sample and never contacts the network.

> Defensive tool: use it on systems you own or are authorised to clean.

---

## TL;DR

```bash
python3 anti_tailgate.py scan .                    # look. changes nothing
python3 anti_tailgate.py repos ~/work              # which repos are affected?
python3 anti_tailgate.py purge ./my-repo --apply   # clean + git prune + guard
python3 anti_tailgate.py advisories                # the manual steps that matter
```

On Windows, use `python` if that is your interpreter name. Every run ends with an **AFFECTED REPOSITORIES** list and a **NEXT STEPS** block.

---

## What you're up against

The JavaScript you can see is only a downloader. The spreading happens one layer up, with a stolen GitHub token — which is why deleting one file is not enough.

```mermaid
flowchart LR
    A["Payload hidden after 100+ tabs<br/>in a .js / config / font file"] --> B["Read C2 IP from an<br/>Ethereum transaction"]
    B --> C["Fetch two XOR-encrypted stages"]
    C --> D["Steal a GitHub token"]
    D --> E["Amend + force-push<br/>every writable repo"]
    E --> F["Ride into someone else's<br/>open PR branch"]
    F --> A
```

The loop closes when the next developer opens or builds the poisoned branch. Local cleanup breaks this side of it; credential rotation and GitHub-side GC break the rest.

---

## The workflow

```mermaid
flowchart TD
    S["Suspect infection"] --> SCAN["1 · scan PATH<br/>read-only"]
    SCAN --> Q{"Indicators found?"}
    Q -- No --> OK["Keep the pre-commit guard<br/>Done."]
    Q -- Yes --> REPOS["2 · repos PARENT<br/>list affected repos + remotes"]
    REPOS --> PURGE["3 · purge PATH --apply<br/>clean · git prune · guard"]
    PURGE --> NEXT["4 · NEXT STEPS<br/>rotate tokens · GitHub Support GC<br/>notify fork owners"]
    NEXT --> VER["5 · verify PATH"]
    VER --> Q2{"Clean?"}
    Q2 -- No --> PURGE
    Q2 -- Yes --> OK
```

Nothing is changed without `--apply`. Mutating commands are dry runs by default; modified files are backed up, and whole malicious files are moved to a quarantine folder.

---

## Commands

| Command | What it does |
| --- | --- |
| `scan PATH` | Read-only scan of files. Exit `1` if anything is found. Also supports `--staged`, `--tracked` and `--fail-on-findings` for CI. |
| `repos PATH` | Discover every git repo under a folder and list which are **affected**, with remote URLs, findings and poisoned PR refs. `--deep` scans all git objects (default checks `refs/pull/*` only). |
| `clean PATH --apply` | Remove injected tails, strip `node init &&` build hooks, disable auto-tasks, quarantine artefacts. Backs up everything. |
| `git-purge PATH --apply` | Delete malicious PR refs, expire reflogs, run `git gc --prune=now`. Warns when a normal ref needs a manual rewrite. |
| `guard install PATH --apply` | Install a `pre-commit` hook that rejects any commit containing an indicator. `--pre-push` adds a push-time check. Use `guard status` / `guard remove` to manage it. |
| `block-c2 --apply` | Add hosts-file entries for the known Ethereum RPC domains (needs admin/root). `--undo` reverses it. |
| `verify PATH` | Re-scan and report the final state, including guard status. |
| `purge PATH --apply` | The full workflow above: scan → clean → git purge → guard → verify. |
| `advisories` | Print the full manual checklist. |

Useful flags: `--json` (machine-readable), `--quiet`, `--yes` (skip confirmation), `--delete` (permanently delete quarantined files). Exit codes: `0` clean, `1` findings, `2` error.

### What the final report looks like

```
AFFECTED REPOSITORIES - escalate these
  - PayThem
      remote:   https://github.com/ASHIR-TECH/PayThem.git
      path:     /home/you/work/PayThem
      findings: 3 (critical=2, high=1)
      bad PR refs: refs/pull/14/head
      action:   clean/prune locally, then GitHub Support GC + rotate tokens
------------------------------------------------------------------------------
NEXT STEPS - local cleanup is only half the job. Do these from a CLEAN device:
  1. Rotate every credential the infected identity could reach...
  2. Enable approval rules, signed commits, block force-pushes...
  3. Ask GitHub Support to garbage-collect the affected repositories...
  Full checklist: python anti_tailgate.py advisories
```

`purge` captures the affected-repo list **before** cleanup, so a successful local purge does not make the escalation list disappear.

---

## Using it with any AI agent

The tool is agent-friendly: a deterministic CLI, one JSON object with `--json`, meaningful exit codes, and a read-only default. There is **one shared contract** in `AGENTS.md`; each agent below gets there through its own native file.

### Which file does your agent read?

| Agent | File(s) shipped here | How you invoke it |
| --- | --- | --- |
| **Claude Code** | `CLAUDE.md`, `.claude/skills/anti-tailgate/`, `.claude/commands/anti-tailgate.md` | Ask naturally, or `/anti-tailgate <path>` |
| **OpenCode** | `AGENTS.md`, `.opencode/skills/anti-tailgate/`, `.opencode/commands/anti-tailgate.md` | Ask naturally, or `/anti-tailgate <path>` |
| **Antigravity** | `AGENTS.md`, `GEMINI.md`, `.agents/rules/anti-tailgate.md`, `.agents/skills/anti-tailgate/` | Ask naturally, or `/anti-tailgate` |
| **Codex (CLI / IDE)** | `AGENTS.md` | Just ask — it is auto-loaded |
| **Cursor** | `.cursor/rules/anti-tailgate.mdc` | Ask; the rule activates when the task matches |
| **GitHub Copilot Chat** | `.github/copilot-instructions.md` | Ask in chat |
| **Windsurf, Roo, Aider, others** | `AGENTS.md` (widely supported) | Ask naturally |
| **Lovable / browser-only builders** | nothing auto-loaded | Paste the prompt below; or run the CLI locally/CI and paste the `--json` output |

Open the repo with your agent and try:

```text
Is my repo infected with Tailgate?
```

### One prompt, any agent

Works in Claude, OpenCode, Antigravity, Codex, Cursor, Copilot, Lovable — anywhere you can talk to an agent:

```text
Use the Anti-Tailgate tool in this repository against /path/to/repo.
1. Run: python3 anti_tailgate.py scan /path/to/repo   (read-only).
2. If it finds anything, run: python3 anti_tailgate.py repos /path/to/parent
   and show me the affected repositories with their remote URLs.
3. Do NOT use --apply, --delete or --yes unless I explicitly approve it.
4. Explain the NEXT STEPS block in plain language. Credentials must be
   rotated from a clean device — never try to do that in this session.
```

If the agent has no shell access (e.g. a browser-only builder), run those two commands locally or in CI and paste the JSON report into the chat.

### Portable setup for another repository

Copy the canonical contract plus the adapters you need:

```bash
cp AGENTS.md GEMINI.md CLAUDE.md /path/to/other-repo/
cp anti_tailgate.py iocs.py /path/to/other-repo/
cp -r .claude .opencode .agents .cursor .github /path/to/other-repo/
```

### Automation / MCP-style wrappers

Use `--json` (exactly one JSON object) and the exit codes:

```python
import json, subprocess, sys

def anti_tailgate(path: str, *args: str) -> dict:
    cmd = [sys.executable, "anti_tailgate.py", *args, path, "--json"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return {
        "exit_code": p.returncode,        # 0 clean, 1 findings, 2 error
        "report": json.loads(p.stdout or "{}"),
        "stderr": p.stderr,
    }

print(anti_tailgate("/srv/app", "scan"))
```

Add `--yes` only in fully automated pipelines you control; humans should approve `--apply`.

**Guardrails for every agent:** always scan first; never `--delete` without explicit human confirmation; don't rewrite repos you don't own; never attempt credential rotation in an agent session; always surface the NEXT STEPS block to the user.

---

## Safety in short

- Nothing changes without `--apply`.
- Backups go to `<target>/.anti-tailgate-quarantine/backup/`; quarantined files go to `.../files/`. That folder is added to `.gitignore`.
- Injection removal keeps everything before the first payload tail byte-for-byte.
- The tool's own docs and tests carry a sentinel marker so they are not flagged as infections.
- Payloads are matched as bytes/regexes only — no sample code is run.
- The real infected sample lives in `malware/` locally but is **not published**; tests that need it skip automatically on a fresh clone.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

21 tests using synthetic infected files and a temporary git repo. No network, no real sample execution.

## Layout

```
anti_tailgate.py                    tool + engine
iocs.py                             indicators and rules
AGENTS.md                           the shared contract (OpenCode, Codex, Antigravity, …)
CLAUDE.md / GEMINI.md               imports of AGENTS.md for Claude / Antigravity
.claude/                            Claude skill + /anti-tailgate command
.opencode/                          OpenCode skill + /anti-tailgate command
.agents/                            Antigravity rule + skill
.cursor/rules/                      Cursor rule
.github/copilot-instructions.md     Copilot Chat
tests/test_anti_tailgate.py         tests
Report/                             incident report (read-only)
malware/                            local-only sample (gitignored, not published)
```
> DEVELOPED BY CONTRACTOR-X
