# anti-tailgate: reference-data
"""Tests for Anti-Tailgate (stdlib unittest, no network, no sample execution)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import anti_tailgate as at  # noqa: E402
import iocs  # noqa: E402


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="at-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detects_injected_tail(self):
        payload = "var z = '-12694-3';" + "hAJAesq_JLSEuFACQC" + "(global,require);"
        f = write(self.tmp / "postcss.config.js", "module.exports = {};\n" + "\t" * 120 + payload)
        findings, count = at.Scanner(self.tmp).scan()
        ids = {x.rule.id for x in findings}
        self.assertEqual(count, 1)
        self.assertIn("OBF-MARKER", ids)
        self.assertIn("TAB-TAIL", ids)
        self.assertTrue(any(x.path.endswith("postcss.config.js") for x in findings))

    def test_detects_known_hash_sample(self):
        src = ROOT / "malware" / "qrcode-bundle.js"
        if not src.exists():
            self.skipTest("malware sample is intentionally not published")
        shutil.copy2(src, self.tmp / "qrcode-bundle.js")
        findings, _ = at.Scanner(self.tmp).scan()
        self.assertTrue(any(x.rule.id == "KNOWN-HASH" for x in findings))

    def test_detects_filename_and_path_rules(self):
        write(self.tmp / "temp_auto_push.bat", "echo hi")
        write(self.tmp / "Opentask" / "payload.txt", "hello")
        write(self.tmp / ".vscode" / "ini", "some loader text")
        findings, _ = at.Scanner(self.tmp).scan()
        ids = {x.rule.id for x in findings}
        self.assertIn("GIT-ARTIFACT", ids)
        self.assertIn("HIDDEN-FOLDER", ids)
        self.assertIn("VSCODE-INI", ids)

    def test_detects_build_hook_and_autotask(self):
        write(self.tmp / "package.json", '{"scripts": {"build": "node init && vite build"}}')
        write(self.tmp / "settings.json", '{"task.allowAutomaticTasks": true}')
        findings, _ = at.Scanner(self.tmp).scan()
        ids = {x.rule.id for x in findings}
        self.assertIn("BUILD-HOOK", ids)
        self.assertIn("VSCODE-AUTOTASK", ids)

    def test_fake_font_detection(self):
        write(self.tmp / "fa-solid-400.woff2", "wOF2var z = '1'; function x(){}")
        findings, _ = at.Scanner(self.tmp).scan()
        self.assertTrue(any(x.rule.id == "FAKE-FONT" for x in findings))

    def test_self_files_not_flagged(self):
        findings, _ = at.Scanner(ROOT).scan()
        self.assertFalse(any(x.path in ("anti_tailgate.py", "iocs.py") for x in findings))

    def test_json_output(self):
        output = subprocess.run(
            [sys.executable, str(ROOT / "anti_tailgate.py"), "scan", str(self.tmp), "--json"],
            capture_output=True, text=True, check=False,
        )
        data = json.loads(output.stdout)
        self.assertEqual(data["command"], "scan")
        self.assertIn("findings", data)


class CleanerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="at-clean-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tail_removal_preserves_legitimate_code(self):
        legit = "module.exports = {\n  plugins: []\n};\n"
        payload = "var z = '-12694-3';hAJAesq_JLSEuFACQC(global,require);"
        f = write(self.tmp / "postcss.config.js", legit + "\t" * 100 + payload)
        findings, _ = at.Scanner(self.tmp).scan()
        at.Cleaner(self.tmp, self.tmp / ".anti-tailgate-quarantine").apply(findings)
        self.assertEqual(f.read_text(), legit)

    def test_build_hook_and_autotask_cleanup(self):
        pkg = write(self.tmp / "package.json", '{"scripts": {"build": "node init && vite build"}}')
        settings = write(self.tmp / ".vscode" / "settings.json", '{"task.allowAutomaticTasks": true}')
        findings, _ = at.Scanner(self.tmp).scan()
        at.Cleaner(self.tmp, self.tmp / ".anti-tailgate-quarantine").apply(findings)
        self.assertNotIn("node init &&", pkg.read_text())
        self.assertIn("vite build", pkg.read_text())
        self.assertIn("false", settings.read_text())

    def test_whole_file_quarantined(self):
        f = write(self.tmp / "config.bat", "config")
        findings, _ = at.Scanner(self.tmp).scan()
        at.Cleaner(self.tmp, self.tmp / ".anti-tailgate-quarantine").apply(findings)
        self.assertFalse(f.exists())
        self.assertTrue((self.tmp / ".anti-tailgate-quarantine" / "files" / "config.bat").exists())

    def test_backup_before_edit(self):
        f = write(self.tmp / "postcss.config.js", "module.exports={};\n" + "\t" * 80 + "var z='9';")
        findings, _ = at.Scanner(self.tmp).scan()
        at.Cleaner(self.tmp, self.tmp / ".anti-tailgate-quarantine").apply(findings)
        self.assertTrue((self.tmp / ".anti-tailgate-quarantine" / "backup" / "postcss.config.js").exists())

    def test_verify_clean_after_clean(self):
        write(self.tmp / "postcss.config.js", "module.exports={};\n" + "\t" * 80 + "hAJAesq_JLSEuFACQC")
        findings, _ = at.Scanner(self.tmp).scan()
        at.Cleaner(self.tmp, self.tmp / ".anti-tailgate-quarantine").apply(findings)
        remaining, _ = at.Scanner(self.tmp).scan()
        self.assertEqual(remaining, [])


class GitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="at-git-"))
        subprocess.run(["git", "init", "-q", str(self.tmp)], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "config", "user.email", "a@b.c"], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "config", "user.name", "Test"], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_git_purge_detects_and_removes_malicious_ref(self):
        write(self.tmp / "app.js", "console.log('ok');\n")
        subprocess.run(["git", "-C", str(self.tmp), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "commit", "-qm", "clean"], check=True)
        # Create a malicious PR ref whose tree contains an infected file.
        write(self.tmp / "app.js", "console.log('ok');\n" + "\t" * 100 + "hAJAesq_JLSEuFACQC")
        subprocess.run(["git", "-C", str(self.tmp), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "commit", "-qm", "clean"], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "update-ref", "refs/pull/14/head", "HEAD"], check=True)
        subprocess.run(
            ["git", "-C", str(self.tmp), "reset", "--hard", "HEAD~1"],
            check=True, capture_output=True,
        )

        purger = at.GitPurger(self.tmp)
        report = purger.analyze()
        self.assertTrue(report["malicious_blobs"])
        self.assertIn("refs/pull/14/head", report["malicious_refs"])

        purger.purge(report)
        after = purger.analyze()
        self.assertNotIn("refs/pull/14/head", after["malicious_refs"])
        self.assertEqual(after["malicious_blobs"], [])

    def test_guard_install_status_remove(self):
        guard = at.GuardInstaller(self.tmp)
        guard.install()
        self.assertTrue(guard.status()["pre-commit"])
        hook = self.tmp / ".git" / "hooks" / "pre-commit"
        self.assertIn("Anti-Tailgate guard", hook.read_text())
        guard.remove()
        self.assertFalse(guard.status()["pre-commit"])

    def test_guard_blocks_infected_staged_file(self):
        guard = at.GuardInstaller(self.tmp)
        guard.install()
        write(self.tmp / "app.js", "var a=1;\n" + "\t" * 100 + "hAJAesq_JLSEuFACQC")
        subprocess.run(["git", "-C", str(self.tmp), "add", "."], check=True)
        hook = self.tmp / ".git" / "hooks" / "pre-commit"
        result = subprocess.run(["sh", str(hook)], cwd=str(self.tmp), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


class RepoSweepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="at-repos-"))
        self.parent = self.tmp / "work"
        self.parent.mkdir()
        for name in ("infected", "clean"):
            repo = self.parent / name
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@t.t"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
            write(repo / "app.js", "console.log(1);\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin",
                            f"https://github.com/Example/{name}.git"], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_discovers_and_flags_affected_repo(self):
        write(self.parent / "infected" / "package.json",
              '{"scripts":{"build":"node init && vite"}}')
        reports = at.RepoScanner(self.parent).sweep()
        self.assertEqual(len(reports), 2)
        affected = [r for r in reports if r.affected]
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0].name, "infected")
        self.assertIn("https://github.com/Example/infected.git", affected[0].remotes)

    def test_pr_ref_only_git_analysis(self):
        repo = self.parent / "infected"
        write(repo / "app.js", "console.log(1);\n" + "\t" * 100 + "hAJAesq_JLSEuFACQC")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "clean"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "update-ref", "refs/pull/7/head", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(repo), "reset", "--hard", "-q", "HEAD~1"],
                       check=True, capture_output=True)
        report = at.GitPurger(repo).analyze(pr_refs_only=True)
        self.assertIn("refs/pull/7/head", report["malicious_refs"])

    def test_repos_cli_lists_names_and_next_steps(self):
        write(self.parent / "infected" / "package.json",
              '{"scripts":{"build":"node init && vite"}}')
        result = subprocess.run(
            [sys.executable, str(ROOT / "anti_tailgate.py"), "repos", str(self.parent)],
            capture_output=True, text=True, check=False,
        )
        self.assertIn("AFFECTED REPOSITORIES", result.stdout)
        self.assertIn("infected", result.stdout)
        self.assertIn("NEXT STEPS", result.stdout)
        self.assertEqual(result.returncode, 1)

    def test_repos_cli_json(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "anti_tailgate.py"), "repos", str(self.parent), "--json"],
            capture_output=True, text=True, check=False,
        )
        data = json.loads(result.stdout)
        self.assertEqual(data["command"], "repos")
        self.assertEqual(len(data["repositories"]), 2)
        self.assertEqual(data["affected"], [])


class UtilityTests(unittest.TestCase):
    def test_injection_offsets_and_strip(self):
        data = b"const x = 1;\n" + b"\t" * 90 + b"var z='1';payload"
        cleaned, cut = at.strip_tail(data)
        self.assertIsNotNone(cut)
        self.assertEqual(cleaned, b"const x = 1;\n")

    def test_advisories_mentions_credentials(self):
        self.assertIn("Rotate EVERY credential", at.ADVISORY)


if __name__ == "__main__":
    unittest.main(verbosity=2)
