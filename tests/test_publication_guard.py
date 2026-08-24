from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[1]
SCANNER = REPOSITORY / "scripts" / "publication_guard.py"


class PublicationGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_scanner(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(SCANNER), *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_hash_scan_detects_private_term_without_printing_it(self) -> None:
        private_term = "internal-example-identifier"
        denylist = self.root / "denylist.txt"
        denylist.write_text(private_term + "\n", encoding="utf-8")
        denylist.chmod(0o600)
        hashes = self.root / "hashes.txt"
        generated = self.run_scanner(
            "hash-denylist", "--denylist", str(denylist), "--output", str(hashes)
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        self.assertNotIn(private_term, hashes.read_text(encoding="ascii"))

        candidate = self.root / "candidate.txt"
        candidate.write_text(f"prefix {private_term} suffix\n", encoding="utf-8")
        scanned = self.run_scanner("scan", "--hash-file", str(hashes), str(candidate))
        self.assertEqual(scanned.returncode, 1)
        self.assertIn("private denylist hash match", scanned.stderr)
        self.assertNotIn(private_term, scanned.stderr)

    def test_denylist_requires_mode_0600(self) -> None:
        denylist = self.root / "denylist.txt"
        denylist.write_text("private-example-value\n", encoding="utf-8")
        denylist.chmod(0o644)
        candidate = self.root / "candidate.txt"
        candidate.write_text("public\n", encoding="utf-8")
        result = self.run_scanner("scan", "--denylist", str(denylist), str(candidate))
        self.assertEqual(result.returncode, 2)
        self.assertIn("mode must be 0600", result.stderr)

    def test_generic_secrets_and_unsafe_urls_are_rejected(self) -> None:
        candidate = self.root / "candidate.txt"
        credential = "api" + "_key=definitely-not-public"
        cleartext_url = "http" + "://example.invalid/service"
        candidate.write_text(f"{credential}\n{cleartext_url}\n", encoding="utf-8")
        result = self.run_scanner("scan", str(candidate))
        self.assertEqual(result.returncode, 1)
        self.assertIn("credential assignment", result.stderr)
        self.assertIn("unsafe cleartext URL", result.stderr)

    def test_loopback_and_controller_urls_are_allowed(self) -> None:
        candidate = self.root / "candidate.txt"
        candidate.write_text(
            "http://127.0.0.1:18080/\nhttp://controller:8080/login\n",
            encoding="utf-8",
        )
        result = self.run_scanner("scan", str(candidate))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_runtime_state_filename_is_rejected_even_with_public_content(self) -> None:
        candidate = self.root / "state.json"
        candidate.write_text("{}\n", encoding="utf-8")
        result = self.run_scanner("scan", str(candidate))
        self.assertEqual(result.returncode, 1)
        self.assertIn("runtime credential state", result.stderr)

    def test_git_scan_checks_reachable_historical_objects(self) -> None:
        repository = self.root / "repository"
        repository.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(repository)], check=True)
        subprocess.run(
            ["git", "-C", str(repository), "config", "user.name", "Test Author"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repository), "config", "user.email", "test@example.invalid"],
            check=True,
        )

        private_term = "historical-internal-identifier"
        denylist = self.root / "denylist.txt"
        denylist.write_text(private_term + "\n", encoding="utf-8")
        denylist.chmod(0o600)
        hashes = self.root / "hashes.txt"
        generated = self.run_scanner(
            "hash-denylist", "--denylist", str(denylist), "--output", str(hashes)
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)

        tracked = repository / "tracked.txt"
        tracked.write_text(private_term + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repository), "add", "tracked.txt"], check=True)
        subprocess.run(["git", "-C", str(repository), "commit", "-q", "-m", "first"], check=True)
        tracked.write_text("public content\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repository), "commit", "-q", "-am", "second"], check=True)

        result = self.run_scanner(
            "scan-git",
            "--repository",
            str(repository),
            "--hash-file",
            str(hashes),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("private denylist hash match", result.stderr)
        self.assertNotIn(private_term, result.stderr)


if __name__ == "__main__":
    unittest.main()
