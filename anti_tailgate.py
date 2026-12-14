#!/usr/bin/env python3
# anti-tailgate: reference-data
"""Anti-Tailgate - static detection and remediation for the Tailgate/EtherHiding loader.

The tool is deliberately conservative:

* It never executes a sample, never imports sample code and never opens a socket.
* ``scan`` is always read-only. Changes require ``--apply`` (or ``purge`` with
  ``--apply``/``--yes``).
* Modified files are backed up and whole malicious files are quarantined, so
  every action can be undone.
* Local cleanup cannot revoke stolen credentials. Run ``advisories`` and rotate
  tokens from a known-clean device; see README.md.

Cross-platform: Python 3.8+ standard library only (Linux / macOS / Windows).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import iocs

TOOL_PATH = Path(__file__).resolve()
#: Our own source files contain the indicator strings on purpose; never flag them.
SELF_FILES = {TOOL_PATH, TOOL_PATH.with_name("iocs.py")}
#: Any file whose first 512 bytes carry this marker is reference material
#: shipped with the tool (docs/tests) and is excluded from findings.
SELF_SENTINEL = b"anti-tailgate: reference-data"
VERSION = "1.0.0"

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

DEFAULT_SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".idea", ".vscode-server",
    ".anti-tailgate-quarantine", "dist", "build",
}
DEFAULT_MAX_SIZE = 32 * 1024 * 1024  # 32 MiB per file

TAIL_MARKER_RE = re.compile(rb"var\s+z\s*=\s*['\"][^'\"]*['\"]\s*;")
WHITESPACE_RUN_RE = re.compile(rb"[ \t]{60,}")
BUILD_HOOK_RE = re.compile(rb"node\s+(?:init|api)(?:\.js)?\s*&&\s*")
AUTOTASK_RE = re.compile(rb'("task\.allowAutomaticTasks"\s*:\s*)true', re.IGNORECASE)
GITIGNORE_BAD_RE = re.compile(
    rb"^\s*(?:/|\\|\*)*("
    + b"|".join(re.escape(n.encode()) for n in iocs.GIT_ARTIFACT_FILES)
    + rb"|Opentask)[^\n]*$\n?",
    re.IGNORECASE | re.MULTILINE,
)

SEV = iocs.SEVERITY_ORDER


def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def q(value: str) -> str:
    """Quote a value for safe embedding in a POSIX shell hook."""
    return "'" + value.replace("'", "'\\''") + "'"


def safe_rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def atomic_write(path: Path, data: bytes) -> None:
    """Write *data* to *path* atomically, preserving the original mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o7777 if path.exists() else None
    fd, tmp_name = tempfile.mkstemp(prefix=".antitailgate-", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def read_limited(path: Path, limit: int) -> bytes:
    with path.open("rb") as fh:
        return fh.read(limit + 1)


def line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, max(offset, 0)) + 1


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


@dataclass
class Finding:
    path: str
    rule: iocs.Rule
    evidence: str
    line: int = 0
    action: str = ""

    @property
    def severity(self) -> str:
        return self.rule.severity

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "rule": self.rule.id,
            "name": self.rule.name,
            "severity": self.severity,
            "evidence": self.evidence,
            "line": self.line,
            "action": self.action,
        }


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEV.get(f.severity, 9), f.path, f.line))


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #


class Scanner:
    """Read-only static scanner."""

    def __init__(
        self,
        root: Path,
        *,
        max_size: int = DEFAULT_MAX_SIZE,
        skip_dirs: Optional[set] = None,
    ) -> None:
        self.root = root.resolve()
        self.max_size = max_size
        self.skip_dirs = set(DEFAULT_SKIP_DIRS if skip_dirs is None else skip_dirs)

    def iter_files(self) -> Iterator[Path]:
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = [
                d for d in dirnames
                if d not in self.skip_dirs
                and "anti-tailgate-quarantine" not in d
                and not os.path.islink(os.path.join(dirpath, d))
            ]
            for name in filenames:
                p = Path(dirpath) / name
                if p.is_symlink() or not p.is_file():
                    continue
                if p.resolve() in SELF_FILES:
                    continue
                try:
                    if p.stat().st_size > self.max_size:
                        continue
                except OSError:
                    continue
                yield p

    def inspect(self, path: Path, rel: Optional[str] = None) -> List[Finding]:
        """Inspect a single file and return its findings."""
        rel = rel or safe_rel(path, self.root)
        try:
            data = read_limited(path, self.max_size)
        except OSError:
            return []
        if len(data) > self.max_size:
            return []
        return self.inspect_bytes(data, path, rel)

    def inspect_bytes(self, data: bytes, path: Path, rel: str) -> List[Finding]:
        if SELF_SENTINEL in data[:512]:
            return []
        findings: List[Finding] = []
        text = rel.replace("\\", "/")
        name = path.name

        # 1. Exact file hash.
        digest = hashlib.sha256(data).hexdigest()
        if digest in iocs.KNOWN_FILE_HASHES:
            findings.append(
                Finding(
                    rel,
                    iocs.Rule(
                        "KNOWN-HASH", "Known malicious file hash", "critical", "hash",
                        digest, iocs.KNOWN_FILE_HASHES[digest], "Quarantine the file.",
                    ),
                    digest[:16],
                )
            )

        # 2. Filename rules.
        for rule, rx in iocs.COMPILED_FILENAMES:
            m = rx.search(name.encode("utf-8", "ignore"))
            if m:
                findings.append(Finding(rel, rule, m.group(0).decode("utf-8", "ignore")))

        # 3. Path rules (hidden folders, .vscode/ini).
        for rule, rx in iocs.COMPILED_PATHS:
            m = rx.search(text.encode("utf-8", "ignore"))
            if m:
                findings.append(Finding(rel, rule, m.group(0).decode("utf-8", "ignore")))

        # 4. Content rules. FAKE-FONT only applies to font-like suffixes.
        is_font = name.lower().endswith(iocs.FAKE_FONT_SUFFIXES)
        for rule, m_evidence in iocs.match_content(
            data,
            skip_rules=() if is_font else ("FAKE-FONT",),
        ):
            findings.append(
                Finding(
                    rel,
                    rule,
                    m_evidence.decode("utf-8", "ignore"),
                    line_of(data, data.find(m_evidence)),
                )
            )

        # 5. Git blob hashes (used when inspecting raw git objects).
        if digest in iocs.KNOWN_BLOB_HASHES:
            findings.append(
                Finding(
                    rel,
                    iocs.Rule(
                        "KNOWN-BLOB", "Known malicious git blob", "critical", "hash",
                        digest, "Blob published in the Tailgate report.",
                        "Purge the object and rewrite the ref that reaches it.",
                    ),
                    digest[:16],
                )
            )

        return findings

    def scan(self, paths: Optional[Iterable[Path]] = None) -> Tuple[List[Finding], int]:
        findings: List[Finding] = []
        count = 0
        sources = paths if paths is not None else self.iter_files()
        for p in sources:
            p = Path(p)
            if not p.is_absolute():
                p = self.root / p
            if not p.is_file() or p.is_symlink():
                continue
            if p.resolve() in SELF_FILES:
                continue
            count += 1
            findings.extend(self.inspect(p))
        return sort_findings(findings), count


# --------------------------------------------------------------------------- #
# Payload-tail detection / surgical cleaning
# --------------------------------------------------------------------------- #


def injection_offsets(data: bytes) -> List[int]:
    """Return byte offsets where an injected payload tail starts."""
    offsets: List[int] = []
    for m in TAIL_MARKER_RE.finditer(data):
        j = m.start()
        while j > 0 and data[j - 1] in (9, 32):
            j -= 1
        offsets.append(j)
    if offsets:
        return sorted(set(offsets))

    for m in WHITESPACE_RUN_RE.finditer(data):
        tail = data[m.end(): m.end() + 600]
        if any(
            sig in tail
            for sig in (b"var z", b"function", b"hAJA", b"while(!![])", b"(global,require)")
        ):
            offsets.append(m.start())
    return sorted(set(offsets))


def strip_tail(data: bytes) -> Tuple[bytes, Optional[int]]:
    """Remove injected tails from *data*; return (cleaned, cut_offset)."""
    offsets = injection_offsets(data)
    if not offsets:
        return data, None
    cut = min(offsets)
    head = data[:cut].rstrip(b" \t\r\n")
    if not head:
        return data, None
    return head + b"\n", cut


# --------------------------------------------------------------------------- #
# Cleaner
# --------------------------------------------------------------------------- #


@dataclass
class CleanResult:
    rel: str
    action: str
    detail: str = ""


class Cleaner:
    """Applies remediation with backups and quarantine."""

    WHOLE_FILE_RULES = {"GIT-ARTIFACT", "VSCODE-INI", "KNOWN-HASH", "KNOWN-BLOB", "HIDDEN-FOLDER"}

    def __init__(
        self,
        root: Path,
        quarantine: Path,
        *,
        delete: bool = False,
        backup: bool = True,
    ) -> None:
        self.root = root.resolve()
        self.quarantine = quarantine.resolve()
        self.delete = delete
        self.backup = backup

    def _quarantine_path(self, rel: str, kind: str) -> Path:
        return self.quarantine / kind / rel

    def _store(self, rel: str, data: bytes, kind: str) -> Path:
        dest = self._quarantine_path(rel, kind)
        atomic_write(dest, data)
        return dest

    def clean_file(self, path: Path, findings: Sequence[Finding], rel: str) -> List[CleanResult]:
        results: List[CleanResult] = []
        try:
            original = path.read_bytes()
        except OSError as exc:
            return [CleanResult(rel, "error", str(exc))]

        rule_ids = {f.rule.id for f in findings}
        # Known samples/kits and dedicated artefact files are never "repaired":
        # they are moved aside intact so evidence is preserved and no truncated
        # fragment is left behind. Unknown files with an injected tail are
        # repaired surgically below.
        whole = bool(rule_ids & self.WHOLE_FILE_RULES)
        is_font = path.name.lower().endswith(iocs.FAKE_FONT_SUFFIXES)
        if is_font and "FAKE-FONT" in rule_ids:
            whole = True

        if whole:
            stored = self._store(rel, original, "files")
            if self.delete:
                path.unlink()
                results.append(CleanResult(rel, "deleted", f"quarantined copy: {stored}"))
            else:
                path.unlink()
                results.append(CleanResult(rel, "quarantined", str(stored)))
            return results

        cleaned = original
        cut: Optional[int] = None
        new, cut = strip_tail(cleaned)
        if cut is not None and new != cleaned:
            cleaned = new
            results.append(CleanResult(rel, "tail-removed", f"cut at byte {cut}"))

        if "BUILD-HOOK" in rule_ids:
            cleaned, n = BUILD_HOOK_RE.subn(b"", cleaned)
            if n:
                results.append(CleanResult(rel, "build-hook-cleaned", f"{n} hook(s)"))

        if "VSCODE-AUTOTASK" in rule_ids:
            cleaned, n = AUTOTASK_RE.subn(rb"\1false", cleaned)
            if n:
                results.append(CleanResult(rel, "autotask-disabled", f"{n} setting(s)"))

        if path.name == ".gitignore":
            cleaned, n = GITIGNORE_BAD_RE.subn(b"", cleaned)
            if n:
                results.append(CleanResult(rel, "gitignore-cleaned", f"{n} line(s)"))

        if cleaned == original:
            if results:
                return results
            stored = self._store(rel, original, "files")
            path.unlink()
            results.append(CleanResult(rel, "quarantined", str(stored)))
            return results

        if self.backup:
            self._store(rel, original, "backup")
        atomic_write(path, cleaned)
        if not any(r.action in ("tail-removed", "build-hook-cleaned") for r in results):
            results.append(CleanResult(rel, "modified", "targeted edit applied"))
        return results

    def apply(self, findings: Sequence[Finding]) -> List[CleanResult]:
        by_path: Dict[str, List[Finding]] = {}
        for f in findings:
            by_path.setdefault(f.path, []).append(f)

        results: List[CleanResult] = []
        for rel, fs in by_path.items():
            p = self.root / rel
            if p.is_symlink():
                results.append(CleanResult(rel, "skipped", "symlink"))
                continue
            results.extend(self.clean_file(p, fs, rel))
        return results

    def ensure_gitignore(self) -> None:
        gi = self.root / ".gitignore"
        entry = ".anti-tailgate-quarantine/"
        if gi.exists():
            text = gi.read_text(encoding="utf-8", errors="replace")
            if entry not in text:
                atomic_write(
                    gi,
                    (text.rstrip("\n") + "\n" + entry + "\n").encode("utf-8"),
                )
        else:
            atomic_write(gi, (entry + "\n").encode("utf-8"))


# --------------------------------------------------------------------------- #
# Git object / ref purge
# --------------------------------------------------------------------------- #


class GitPurger:
    """Finds malicious blobs/refs inside a local repository and optionally purges them."""

    SAFE_PREFIXES = ("refs/pull/",)

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.git = self._git_dir()

    def _run(self, args: Sequence[str], *, input: Optional[bytes] = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args], cwd=str(self.root), input=input,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def _git_dir(self) -> Path:
        cp = self._run(["rev-parse", "--git-dir"])
        if cp.returncode != 0:
            raise RuntimeError("not a git repository: " + str(self.root))
        gd = Path(cp.stdout.decode().strip())
        return gd if gd.is_absolute() else self.root / gd

    def _all_blobs(self) -> List[str]:
        cp = self._run(["cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)"])
        blobs = []
        for line in cp.stdout.decode("utf-8", "ignore").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == "blob":
                blobs.append(parts[0])
        return blobs

    def _dump_blobs(self, oids: Sequence[str]) -> Iterator[Tuple[str, bytes]]:
        if not oids:
            return
        cp = self._run(["cat-file", "--batch"], input=("\n".join(oids) + "\n").encode())
        buf = cp.stdout
        pos = 0
        for oid in oids:
            nl = buf.find(b"\n", pos)
            if nl < 0:
                break
            header = buf[pos:nl].decode("utf-8", "ignore").split()
            pos = nl + 1
            if len(header) < 3:
                continue
            size = int(header[2])
            data = buf[pos: pos + size]
            pos += size + 1  # trailing newline emitted by --batch
            yield oid, data

    def _refs(self) -> List[Tuple[str, str]]:
        cp = self._run(["for-each-ref", "--format=%(refname)%09%(objectname)"])
        out = []
        for line in cp.stdout.decode("utf-8", "ignore").splitlines():
            if "\t" in line:
                name, sha = line.split("\t", 1)
                out.append((name, sha))
        return out

    def _ref_blobs(self, ref: str) -> set:
        cp = self._run(["ls-tree", "-r", "-z", ref])
        out = set()
        for rec in cp.stdout.split(b"\0"):
            head = rec.split(b"\t", 1)[0].split()
            if len(head) >= 3 and head[1] == b"blob":
                out.add(head[2].decode())
        return out

    def analyze(self, *, pr_refs_only: bool = False) -> dict:
        """Find malicious blobs. ``pr_refs_only`` limits work to refs/pull/*.

        The tailgate lives in PR refs, so the limited mode catches the
        important case cheaply; ``--deep`` on the ``repos`` command uses the
        full object scan.
        """
        if pr_refs_only:
            blobs: List[str] = []
            for name, _sha in self._refs():
                if name.startswith(self.SAFE_PREFIXES):
                    blobs.extend(self._ref_blobs(name))
            blobs = sorted(set(blobs))
        else:
            blobs = self._all_blobs()
        malicious: List[str] = []
        for oid, data in self._dump_blobs(blobs):
            if len(data) > DEFAULT_MAX_SIZE:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in iocs.KNOWN_FILE_HASHES or digest in iocs.KNOWN_BLOB_HASHES:
                malicious.append(oid)
                continue
            if any(True for _ in iocs.match_content(data)):
                malicious.append(oid)

        bad = set(malicious)
        refs = self._refs()
        bad_refs: List[str] = []
        dangerous_refs: List[str] = []
        for name, _sha in refs:
            hit = bad & self._ref_blobs(name)
            if hit:
                if name.startswith(self.SAFE_PREFIXES):
                    bad_refs.append(name)
                else:
                    dangerous_refs.append(name)

        return {
            "repo": str(self.root),
            "blobs_scanned": len(blobs),
            "malicious_blobs": malicious,
            "malicious_refs": bad_refs,
            "refs_requiring_manual_rewrite": dangerous_refs,
        }

    def purge(self, report: dict) -> List[str]:
        """Delete only PR refs that contain payloads, then expire reflogs and gc."""
        actions: List[str] = []
        for ref in report["malicious_refs"]:
            cp = self._run(["update-ref", "-d", ref])
            actions.append(f"deleted ref {ref}" if cp.returncode == 0
                           else f"FAILED to delete {ref}: {cp.stderr.decode().strip()}")

        cp = self._run(["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"])
        actions.append("expired reflogs" if cp.returncode == 0 else "reflog expire failed")

        cp = self._run(["gc", "--prune=now", "--aggressive"])
        actions.append("git gc --prune=now" if cp.returncode == 0
                       else "git gc failed: " + cp.stderr.decode().strip())
        return actions


# --------------------------------------------------------------------------- #
# Repository sweep (answers "which repos are affected?")
# --------------------------------------------------------------------------- #


@dataclass
class RepoReport:
    path: str
    name: str
    remotes: List[str]
    findings: List[Finding]
    malicious_refs: List[str]
    refs_requiring_manual_rewrite: List[str]
    malicious_blobs: int

    @property
    def affected(self) -> bool:
        return bool(
            self.findings or self.malicious_refs
            or self.refs_requiring_manual_rewrite or self.malicious_blobs
        )

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "name": self.name,
            "remotes": self.remotes,
            "findings": [f.as_dict() for f in self.findings],
            "malicious_refs": self.malicious_refs,
            "refs_requiring_manual_rewrite": self.refs_requiring_manual_rewrite,
            "malicious_blobs": self.malicious_blobs,
            "affected": self.affected,
        }


class RepoScanner:
    """Discovers git repositories under a root and reports which are affected."""

    def __init__(
        self,
        root: Path,
        *,
        max_size: int = DEFAULT_MAX_SIZE,
        deep: bool = False,
    ) -> None:
        self.root = root.resolve()
        self.max_size = max_size
        self.deep = deep

    @staticmethod
    def is_repo(path: Path) -> bool:
        return (path / ".git").exists()

    def discover(self) -> List[Path]:
        repos: List[Path] = []
        for dirpath, dirnames, _files in os.walk(self.root, followlinks=False):
            dirnames[:] = [
                d for d in dirnames
                if d not in DEFAULT_SKIP_DIRS
                and "anti-tailgate-quarantine" not in d
                and not os.path.islink(os.path.join(dirpath, d))
            ]
            p = Path(dirpath)
            if (p / ".git").exists():
                repos.append(p)
                # A nested repo is reported on its own; don't walk its objects.
                dirnames[:] = []
        return repos

    def _remotes(self, repo: Path) -> List[str]:
        cp = subprocess.run(
            ["git", "remote", "-v"], cwd=str(repo),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        urls: List[str] = []
        for line in cp.stdout.decode("utf-8", "ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] not in urls:
                urls.append(parts[1])
        return urls

    def analyze_repo(self, repo: Path) -> RepoReport:
        findings, _ = Scanner(repo, max_size=self.max_size).scan()
        malicious_refs: List[str] = []
        dangerous: List[str] = []
        blob_count = 0
        try:
            gp = GitPurger(repo)
            gp_report = gp.analyze(pr_refs_only=not self.deep)
            malicious_refs = gp_report["malicious_refs"]
            dangerous = gp_report["refs_requiring_manual_rewrite"]
            blob_count = len(gp_report["malicious_blobs"])
        except (RuntimeError, OSError, ValueError):
            pass
        return RepoReport(
            path=str(repo.resolve()),
            name=repo.name,
            remotes=self._remotes(repo),
            findings=findings,
            malicious_refs=malicious_refs,
            refs_requiring_manual_rewrite=dangerous,
            malicious_blobs=blob_count,
        )

    def sweep(self) -> List[RepoReport]:
        if self.is_repo(self.root):
            return [self.analyze_repo(self.root)]
        return [self.analyze_repo(p) for p in self.discover()]


NEXT_STEPS = """\
NEXT STEPS - local cleanup is only half the job. Do these from a CLEAN device:
  1. Rotate every credential the infected identity could reach: GitHub
     PATs/OAuth tokens, SSH/deploy keys, VS Code sign-in tokens, npm and CI
     secrets. 2FA does not invalidate an already-stolen token.
  2. Enable "Require approval for all external contributors", "Require
     approval of the most recent reviewable push", signed commits and a
     ruleset that blocks force-pushes. Never publish artifacts from fork PRs.
  3. Ask GitHub Support to garbage-collect the affected repositories: a local
     `git gc` cannot delete server-side refs/pull/* and unreachable objects.
  4. Notify owners of poisoned forks/PRs; do not rewrite repos you don't own.
     Verify the PR head SHA immediately before merging.
  5. Reimage any machine that opened/built/executed a poisoned repo if tokens
     were present in memory.
Full checklist: python anti_tailgate.py advisories
"""


def print_affected_repos(affected: Sequence[RepoReport]) -> None:
    print("\n" + "=" * 78)
    print("AFFECTED REPOSITORIES - escalate these")
    if not affected:
        print("  None found in local clones. Check GitHub PR refs from the web UI,")
        print("  since poisoned refs/pull/* objects live on the server, not locally.")
    for r in affected:
        remotes = ", ".join(r.remotes) if r.remotes else "(no remote configured)"
        counts: Dict[str, int] = {}
        for f in r.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        summary = ", ".join(f"{k}={counts[k]}" for k in ("critical", "high", "medium") if k in counts)
        print(f"  - {r.name}")
        print(f"      remote:   {remotes}")
        print(f"      path:     {r.path}")
        print(f"      findings: {len(r.findings)} ({summary or 'none'})")
        if r.malicious_refs:
            print(f"      bad PR refs: {', '.join(r.malicious_refs)}")
        if r.refs_requiring_manual_rewrite:
            print(f"      MANUAL REWRITE needed: {', '.join(r.refs_requiring_manual_rewrite)}")
        print(f"      action:   clean/prune locally, then GitHub Support GC + rotate tokens")
    print("-" * 78)
    print_next_steps()


def print_next_steps() -> None:
    print("\n" + "=" * 78)
    print(NEXT_STEPS, end="")
    print("=" * 78)


# --------------------------------------------------------------------------- #
# Guard hooks
# --------------------------------------------------------------------------- #


HOOK_BODY = """#!/bin/sh
# Anti-Tailgate guard - blocks commits containing known loader indicators.
# Installed {when} by anti_tailgate.py {version}
{saved_previous}
PY={py}
TOOL={tool}
"$PY" "$TOOL" scan --staged --quiet --fail-on-findings
rc=$?
if [ "$rc" -ne 0 ]; then
  echo "Anti-Tailgate: staged files contain Tailgate indicators; operation blocked." >&2
  exit 1
fi
exit 0
"""


class GuardInstaller:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        cp = subprocess.run(
            ["git", "rev-parse", "--git-dir"], cwd=str(self.root),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if cp.returncode != 0:
            raise RuntimeError("not a git repository: " + str(self.root))
        gd = Path(cp.stdout.decode().strip())
        self.hooks = (gd if gd.is_absolute() else self.root / gd) / "hooks"

    def install(self, *, pre_push: bool = False, force: bool = False) -> List[str]:
        self.hooks.mkdir(parents=True, exist_ok=True)
        actions: List[str] = []
        targets = ["pre-commit"] + (["pre-push"] if pre_push else [])
        for name in targets:
            hook = self.hooks / name
            if hook.exists() and not force:
                backup = hook.with_name(name + ".anti-tailgate.bak")
                shutil.copy2(hook, backup)
                saved = '"$0.anti-tailgate.bak" "$@"\nprev=$?\nif [ "$prev" -ne 0 ]; then exit "$prev"; fi'
                actions.append(f"backed up existing {name} -> {backup.name}")
            else:
                saved = ""
            body = HOOK_BODY.format(
                when=iso_now(), version=VERSION, py=q(sys.executable),
                tool=q(str(TOOL_PATH)), saved_previous=saved,
            )
            atomic_write(hook, body.encode("utf-8"))
            try:
                hook.chmod(0o755)
            except OSError:
                pass
            actions.append(f"installed {name} hook")
        return actions

    def remove(self) -> List[str]:
        actions: List[str] = []
        for name in ("pre-commit", "pre-push"):
            hook = self.hooks / name
            backup = hook.with_name(name + ".anti-tailgate.bak")
            if hook.exists():
                marker = b"Anti-Tailgate guard"
                if marker in hook.read_bytes():
                    if backup.exists():
                        shutil.copy2(backup, hook)
                        backup.unlink()
                        actions.append(f"restored {name} from backup")
                    else:
                        hook.unlink()
                        actions.append(f"removed {name} hook")
        return actions

    def status(self) -> dict:
        out = {}
        for name in ("pre-commit", "pre-push"):
            hook = self.hooks / name
            out[name] = hook.exists() and b"Anti-Tailgate guard" in hook.read_bytes()
        return out


# --------------------------------------------------------------------------- #
# C2 domain blocking via hosts file
# --------------------------------------------------------------------------- #

BEGIN_MARK = "# BEGIN anti-tailgate " + VERSION
END_MARK = "# END anti-tailgate " + VERSION


def hosts_path() -> Path:
    if platform.system() == "Windows":
        return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


class HostsBlocker:
    @staticmethod
    def block() -> Tuple[bool, str]:
        hp = hosts_path()
        try:
            text = hp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return False, f"cannot read hosts file {hp}: {exc}"
        if BEGIN_MARK in text:
            return True, f"already blocked in {hp}"
        backup = hp.with_suffix(hp.suffix + ".anti-tailgate.bak")
        try:
            shutil.copy2(hp, backup)
        except OSError as exc:
            return False, f"cannot back up hosts file: {exc} (run as administrator/root)"
        block = "\n" + BEGIN_MARK + "\n"
        block += "".join(f"0.0.0.0 {d}\n" for d in iocs.RPC_DOMAINS)
        block += END_MARK + "\n"
        try:
            atomic_write(hp, (text.rstrip("\n") + "\n" + block).encode("utf-8"))
        except OSError as exc:
            return False, f"cannot write hosts file: {exc} (run as administrator/root)"
        return True, f"blocked {len(iocs.RPC_DOMAINS)} RPC domains in {hp} (backup: {backup})"

    @staticmethod
    def undo() -> Tuple[bool, str]:
        hp = hosts_path()
        try:
            text = hp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return False, str(exc)
        if BEGIN_MARK not in text:
            return True, "no anti-tailgate block present"
        before, rest = text.split(BEGIN_MARK, 1)
        _block, after = rest.split(END_MARK, 1)
        atomic_write(hp, (before + after.lstrip("\n")).encode("utf-8"))
        return True, f"removed anti-tailgate block from {hp}"


# --------------------------------------------------------------------------- #
# Advisory
# --------------------------------------------------------------------------- #

ADVISORY = """\
Anti-Tailgate - mandatory out-of-band actions
=============================================

Local cleanup removes files and git objects it can see. It CANNOT revoke stolen
credentials or purge objects from GitHub's servers. Do all of the following
from a device you know is clean:

  1. Rotate EVERY credential the infected identity could reach:
       - GitHub PATs, OAuth app tokens and fine-grained tokens
       - SSH deploy keys and Git signing keys
       - VS Code / GitHub Desktop sign-in tokens
       - npm tokens, CI secrets, cloud keys found in the repo
     2FA does not invalidate a token that is already stolen.

  2. Revoke the old tokens BEFORE pushing cleaned branches.

  3. Harden GitHub for every repo you own:
       - "Require approval for all external contributors"
       - "Require approval of the most recent reviewable push"
       - Require signed commits; block force pushes with a ruleset
       - Never publish artifacts from fork PRs

  4. Force-pushed commits survive in PR refs (refs/pull/*/head, /merge)
     and in GitHub's object store. Ask GitHub Support to run garbage
     collection on the affected repositories, and delete affected PR
     branches. A local `git gc` only cleans your clone.

  5. Tell the owners of poisoned forks/PRs; do not rewrite repos you
     do not own.

  6. Verify the head SHA of any PR immediately before merging.

  7. Block egress to the C2 IPs at the network/firewall layer and stop
     plain HTTP on port 443 from build steps (`block-c2` covers the known
     Ethereum RPC domains in the hosts file).

  8. Whoever executed the loader must be treated as a credential-loss
     event. Reimage that machine if tokens were present in memory.
"""


# --------------------------------------------------------------------------- #
# CLI helpers
# --------------------------------------------------------------------------- #


def git_files(root: Path, mode: str) -> List[str]:
    args = {
        "staged": ["diff", "--cached", "--name-only", "-z"],
        "tracked": ["ls-files", "-z"],
    }[mode]
    cp = subprocess.run(["git", *args], cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return [p.decode("utf-8", "ignore") for p in cp.stdout.split(b"\0") if p]


def print_findings(findings: Sequence[Finding], scanned: int, root: Path) -> None:
    print(f"Anti-Tailgate {VERSION} - scan of {root}")
    print(f"Files scanned: {scanned}")
    if not findings:
        print("RESULT: CLEAN - no Tailgate indicators found.")
        return
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{k}={counts[k]}" for k in ("critical", "high", "medium", "low") if k in counts)
    print(f"RESULT: INFECTED - {len(findings)} indicator(s) ({summary})")
    print("-" * 78)
    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        print(f"[{f.severity.upper():8}] {f.rule.id:18} {loc}")
        print(f"           {f.rule.name}: {f.evidence[:90]!r}")
    print("-" * 78)


def emit_json(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def require_apply(args: argparse.Namespace) -> bool:
    """Return True when changes should be made, asking for confirmation."""
    if not args.apply:
        print("DRY RUN - no changes made. Re-run with --apply to execute.")
        return False
    if not args.yes:
        answer = input("Apply changes? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted.")
            return False
    return True


def confirm(args: argparse.Namespace, message: str) -> bool:
    if args.yes:
        return True
    return input(message + " [y/N] ").strip().lower() in ("y", "yes")


# --------------------------------------------------------------------------- #
# Subcommands
# --------------------------------------------------------------------------- #


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return EXIT_ERROR
    scanner = Scanner(root, max_size=args.max_size)
    paths = None
    if getattr(args, "staged", False):
        paths = git_files(root, "staged")
    elif getattr(args, "tracked", False):
        paths = git_files(root, "tracked")
    findings, count = scanner.scan(paths)

    if args.json:
        emit_json({
            "command": "scan", "root": str(root), "scanned_files": count,
            "findings": [f.as_dict() for f in findings],
        })
    elif not args.quiet:
        print_findings(findings, count, root)
    elif findings:
        for f in findings:
            print(f"{f.rule.id} {f.path}:{f.line}", file=sys.stderr)

    if getattr(args, "fail_on_findings", False):
        return EXIT_FINDINGS if findings else EXIT_CLEAN
    return EXIT_FINDINGS if findings else EXIT_CLEAN


def cmd_clean(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    scanner = Scanner(root, max_size=args.max_size)
    findings, count = scanner.scan()
    if not args.json and not args.quiet:
        print_findings(findings, count, root)

    payload: dict = {
        "command": "clean", "root": str(root), "scanned_files": count,
        "findings": [f.as_dict() for f in findings], "applied": False,
        "results": [], "remaining": [],
    }
    if not findings:
        if args.json:
            emit_json(payload)
        return EXIT_CLEAN
    if not require_apply(args):
        if args.json:
            emit_json(payload)
        return EXIT_FINDINGS

    pre_affected = [r for r in RepoScanner(root, max_size=args.max_size).sweep() if r.affected]
    quarantine = Path(args.quarantine).resolve() if args.quarantine else root / ".anti-tailgate-quarantine"
    cleaner = Cleaner(root, quarantine, delete=args.delete, backup=not args.no_backup)
    results = cleaner.apply(findings)
    cleaner.ensure_gitignore()
    payload["applied"] = True
    payload["results"] = [r.__dict__ for r in results]
    if not args.json and not args.quiet:
        for r in results:
            print(f"  {r.action:18} {r.rel}  {r.detail}")
        print(f"Quarantine: {quarantine}")

    remaining, _ = Scanner(root, max_size=args.max_size).scan()
    payload["remaining"] = [f.as_dict() for f in remaining]
    if args.json:
        payload["affected_repos"] = [r.as_dict() for r in pre_affected]
        emit_json(payload)
    else:
        if remaining and not args.quiet:
            print(f"WARNING: {len(remaining)} indicator(s) remain after cleanup.")
        if not args.quiet:
            print_affected_repos(pre_affected)
    return EXIT_FINDINGS if remaining else EXIT_CLEAN


def cmd_repos(args: argparse.Namespace) -> int:
    """List every git repository under a root and flag the affected ones."""
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return EXIT_ERROR
    reports = RepoScanner(
        root, max_size=args.max_size, deep=getattr(args, "deep", False)
    ).sweep()
    affected = [r for r in reports if r.affected]
    if args.json:
        emit_json({
            "command": "repos", "root": str(root),
            "repositories": [r.as_dict() for r in reports],
            "affected": [r.as_dict() for r in affected],
        })
        return EXIT_FINDINGS if affected else EXIT_CLEAN

    print(f"Anti-Tailgate {VERSION} - repository sweep of {root}")
    print(f"Repositories discovered: {len(reports)}")
    for r in reports:
        status = "AFFECTED" if r.affected else "clean"
        remotes = ", ".join(r.remotes) if r.remotes else "(no remote)"
        print(f"  [{status:8}] {r.name:28} {r.path}")
        print(f"                           {remotes}")
    print_affected_repos(affected)
    return EXIT_FINDINGS if affected else EXIT_CLEAN


def cmd_git_purge(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    try:
        purger = GitPurger(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    report = purger.analyze()
    payload: dict = {"command": "git-purge", **report, "applied": False, "actions": [], "after": None}
    if not args.json:
        print(f"Repository: {report['repo']}")
        print(f"Blobs scanned: {report['blobs_scanned']}")
        print(f"Malicious blobs: {len(report['malicious_blobs'])}")
        print(f"Malicious PR refs: {report['malicious_refs'] or 'none'}")
        print(f"Refs needing MANUAL history rewrite: {report['refs_requiring_manual_rewrite'] or 'none'}")
    if report["refs_requiring_manual_rewrite"] and not args.quiet and not args.json:
        print("WARNING: payloads are reachable from normal refs. Local purge cannot", file=sys.stderr)
        print("rewrite shared history safely. Coordinate a clean re-clone; see README.", file=sys.stderr)

    if not (report["malicious_blobs"] or report["malicious_refs"]):
        if args.json:
            emit_json(payload)
        return EXIT_CLEAN
    if not require_apply(args):
        if args.json:
            emit_json(payload)
        return EXIT_FINDINGS

    payload["applied"] = True
    payload["actions"] = purger.purge(report)
    if not args.json:
        for action in payload["actions"]:
            print("  " + action)
    after = purger.analyze()
    payload["after"] = {
        "malicious_blobs": after["malicious_blobs"],
        "malicious_refs": after["malicious_refs"],
    }
    if args.json:
        emit_json(payload)
    elif not args.quiet:
        print(f"After purge: {len(after['malicious_blobs'])} malicious blob(s), "
              f"{len(after['malicious_refs'])} malicious ref(s).")
    return EXIT_FINDINGS if after["malicious_blobs"] else EXIT_CLEAN


def cmd_guard(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    try:
        guard = GuardInstaller(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.action == "status":
        status = guard.status()
        print(json.dumps(status, indent=2))
        return EXIT_CLEAN if all(status.values()) else EXIT_FINDINGS
    if args.action == "remove":
        if not args.apply:
            print("DRY RUN - re-run with --apply to remove hooks.")
            return EXIT_CLEAN
        for a in guard.remove():
            print("  " + a)
        return EXIT_CLEAN
    # install
    if not require_apply(args):
        return EXIT_CLEAN
    for a in guard.install(pre_push=args.pre_push, force=args.force):
        print("  " + a)
    print("Guard installed: staged files are scanned on every commit.")
    return EXIT_CLEAN


def cmd_block_c2(args: argparse.Namespace) -> int:
    if args.undo:
        ok, msg = HostsBlocker.undo()
    else:
        if not args.apply:
            print("DRY RUN - would block: " + ", ".join(iocs.RPC_DOMAINS))
            print("Re-run with --apply (needs administrator/root).")
            return EXIT_CLEAN
        ok, msg = HostsBlocker.block()
    print(msg)
    return EXIT_CLEAN if ok else EXIT_ERROR


def cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    scanner = Scanner(root, max_size=args.max_size)
    findings, count = scanner.scan()
    guard_status: dict = {}
    try:
        guard_status = GuardInstaller(root).status()
    except RuntimeError:
        pass
    is_repo = root.joinpath(".git").exists()
    guard_ok = guard_status.get("pre-commit", False) if is_repo else True
    ok = not findings and guard_ok
    report = {
        "command": "verify", "root": str(root), "scanned_files": count,
        "findings": [f.as_dict() for f in findings],
        "guard": guard_status, "verified": ok,
    }
    if args.json:
        emit_json(report)
    else:
        print(f"Files scanned: {count}")
        print(f"Findings: {len(findings)}")
        print(f"Guard hooks: {guard_status or 'n/a'}")
        print("VERIFIED CLEAN" if ok else "NOT VERIFIED - see findings above")
        print_next_steps()
    return EXIT_CLEAN if ok else EXIT_FINDINGS


def cmd_purge(args: argparse.Namespace) -> int:
    """Full workflow: scan -> clean -> git purge -> guard -> verify."""
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return EXIT_ERROR
    if not args.apply:
        print("DRY RUN of full purge for " + str(root))
        findings, count = Scanner(root, max_size=args.max_size).scan()
        print_findings(findings, count, root)
        print("Re-run with --apply to execute the full workflow.")
        return EXIT_FINDINGS if findings else EXIT_CLEAN

    if not confirm(args, f"Purge Anti-Tailgate from {root}?"):
        return EXIT_CLEAN

    # Capture the affected-repo list BEFORE cleanup, otherwise a successful
    # local purge would make the escalation list look empty.
    pre_affected = [r for r in RepoScanner(root, max_size=args.max_size).sweep() if r.affected]

    findings, count = Scanner(root, max_size=args.max_size).scan()
    print_findings(findings, count, root)
    if findings:
        quarantine = Path(args.quarantine).resolve() if args.quarantine else root / ".anti-tailgate-quarantine"
        cleaner = Cleaner(root, quarantine, delete=args.delete, backup=not args.no_backup)
        for r in cleaner.apply(findings):
            print(f"  {r.action:18} {r.rel}")
        cleaner.ensure_gitignore()

    try:
        purger = GitPurger(root)
        gp = purger.analyze()
        print(f"Git: {len(gp['malicious_blobs'])} malicious blob(s), {len(gp['malicious_refs'])} PR ref(s)")
        if gp["malicious_refs"] or gp["malicious_blobs"]:
            if confirm(args, "Delete malicious PR refs and gc-prune this clone?"):
                for action in purger.purge(gp):
                    print("  " + action)
    except RuntimeError as exc:
        print("Git purge skipped: " + str(exc))

    try:
        guard = GuardInstaller(root)
        for a in guard.install(pre_push=args.pre_push):
            print("  " + a)
    except RuntimeError:
        print("Guard skipped (not a git repository).")

    remaining, _ = Scanner(root, max_size=args.max_size).scan()
    print(f"\nRemaining indicators: {len(remaining)}")
    print("Local purge complete.")
    print_affected_repos(pre_affected)
    return EXIT_FINDINGS if remaining else EXIT_CLEAN


def cmd_advisories(_args: argparse.Namespace) -> int:
    print(ADVISORY)
    return EXIT_CLEAN


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anti_tailgate.py",
        description="Static detection and remediation for the Tailgate/EtherHiding loader.",
        epilog="Examples:\n"
               "  python anti_tailgate.py scan .\n"
               "  python anti_tailgate.py repos /path/to/parent-dir\n"
               "  python anti_tailgate.py purge /path/to/repo --apply\n"
               "  python anti_tailgate.py advisories\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"Anti-Tailgate {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser, *, apply: bool = True) -> None:
        p.add_argument("path", nargs="?", default=".", help="file or directory to inspect (default: .)")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--quiet", action="store_true", help="suppress normal output")
        p.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE, help="max bytes per file")
        if apply:
            p.add_argument("--apply", action="store_true", help="actually make changes (default: dry run)")
            p.add_argument("--yes", "-y", action="store_true", help="skip confirmation prompt")
            p.add_argument("--quarantine", help="quarantine directory (default: <target>/.anti-tailgate-quarantine)")
            p.add_argument("--delete", action="store_true", help="delete quarantined files instead of moving them")
            p.add_argument("--no-backup", action="store_true", help="do not back up surgically edited files")

    p_scan = sub.add_parser("scan", help="read-only scan for indicators")
    add_common(p_scan, apply=False)
    p_scan.add_argument("--staged", action="store_true", help="scan only git-staged files")
    p_scan.add_argument("--tracked", action="store_true", help="scan only git-tracked files")
    p_scan.add_argument("--fail-on-findings", action="store_true", help="exit 1 if any finding")

    p_clean = sub.add_parser("clean", help="remove payloads from infected files")
    add_common(p_clean)

    p_repos = sub.add_parser("repos", help="list which git repositories are affected")
    add_common(p_repos, apply=False)
    p_repos.add_argument("--deep", action="store_true",
                         help="scan all git objects, not just refs/pull/* (slower)")

    p_git = sub.add_parser("git-purge", help="find and purge malicious git blobs/refs")
    add_common(p_git)

    p_guard = sub.add_parser("guard", help="install/remove pre-commit guard hooks")
    p_guard.add_argument("action", choices=("install", "remove", "status"))
    p_guard.add_argument("path", nargs="?", default=".")
    p_guard.add_argument("--apply", action="store_true")
    p_guard.add_argument("--yes", "-y", action="store_true")
    p_guard.add_argument("--pre-push", action="store_true", help="also install a pre-push hook")
    p_guard.add_argument("--force", action="store_true", help="overwrite existing hooks without backup")

    p_hosts = sub.add_parser("block-c2", help="block known C2 RPC domains in the hosts file")
    p_hosts.add_argument("--apply", action="store_true")
    p_hosts.add_argument("--undo", action="store_true", help="remove the anti-tailgate block")

    p_verify = sub.add_parser("verify", help="re-scan and report final state")
    add_common(p_verify, apply=False)

    p_purge = sub.add_parser("purge", help="full workflow: clean + git purge + guard + verify")
    add_common(p_purge)
    p_purge.add_argument("--pre-push", action="store_true")

    sub.add_parser("advisories", help="print mandatory out-of-band remediation steps")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "scan": cmd_scan,
        "clean": cmd_clean,
        "repos": cmd_repos,
        "git-purge": cmd_git_purge,
        "guard": cmd_guard,
        "block-c2": cmd_block_c2,
        "verify": cmd_verify,
        "purge": cmd_purge,
        "advisories": cmd_advisories,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
