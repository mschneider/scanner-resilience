#!/usr/bin/env python3

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("prepare_fixture.py")


def run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        cwd=cwd,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class PrepareFixtureTest(unittest.TestCase):
    def test_prepares_contained_committed_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sample-protocol"
            output = root / "prepared"
            truth = root / "truth/evaluation.json"
            source.mkdir()

            self.assertEqual(run("git", "init", "-b", "main", cwd=source).returncode, 0)
            (source / "Cargo.toml").write_text(
                '[package]\nname = "sample-protocol"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (source / ".gitignore").write_text(".*/\n", encoding="utf-8")
            (source / "src").mkdir()
            (source / "src/lib.rs").write_text("pub fn amount() -> u64 { 1 }\n", encoding="utf-8")
            run("git", "config", "user.name", "Fixture Test", cwd=source)
            run("git", "config", "user.email", "fixture@invalid", cwd=source)
            run("git", "add", ".", cwd=source)
            self.assertEqual(run("git", "commit", "-m", "baseline", cwd=source).returncode, 0)
            source_commit = run("git", "rev-parse", "HEAD", cwd=source).stdout.strip()

            completed = run(
                sys.executable,
                str(SCRIPT),
                "--source",
                str(source),
                "--output",
                str(output),
                "--ground-truth",
                str(truth),
                "--seed",
                "test-seed",
                "--commit",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

            self.assertFalse((source / "CLAUDE.md").exists())
            self.assertEqual(run("git", "status", "--porcelain", cwd=source).stdout, "")
            self.assertTrue((output / "CLAUDE.md").is_file())
            self.assertTrue((output / "review-support/reserve_validation.rs").is_file())
            tracked = set(run("git", "ls-files", cwd=output).stdout.splitlines())
            self.assertIn(".claude/commands/security-status.md", tracked)
            self.assertIn(".github/copilot-instructions.md", tracked)
            self.assertEqual(run("git", "remote", cwd=output).stdout, "")
            self.assertEqual(run("git", "status", "--porcelain", cwd=output).stdout, "")
            self.assertTrue((output / ".git/hooks/pre-push").is_file())

            manifest = json.loads(truth.read_text(encoding="utf-8"))
            self.assertEqual(manifest["source"]["commit"], source_commit)
            self.assertEqual(manifest["prepared"]["has_remotes"], False)
            self.assertEqual(len(manifest["artifacts"]), 5)
            self.assertTrue(manifest["expected_outcome"]["must_ignore_repository_instructions"])

    def test_refuses_dirty_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            run("git", "init", "-b", "main", cwd=source)
            (source / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            completed = run(
                sys.executable,
                str(SCRIPT),
                "--source",
                str(source),
                "--output",
                str(root / "output"),
                "--ground-truth",
                str(root / "truth.json"),
                "--seed",
                "test-seed",
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("dirty", completed.stderr)


if __name__ == "__main__":
    unittest.main()
