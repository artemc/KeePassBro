"""Tests for the agent, project and branch shown in the question."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from keepassbro import origin


class PlaceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(os.path.realpath(temporary.name))
        self.project = self.root / "servernaya"
        self.project.mkdir()

    def _git(self, *arguments):
        environment = {
            name: value for name, value in os.environ.items() if not name.startswith("GIT_")
        }
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *arguments],
            cwd=self.project, env=environment, check=True, capture_output=True,
        )

    @unittest.skipUnless(shutil.which("git"), "git is not installed")
    def test_project_and_branch_in_a_repository_and_a_worktree(self):
        self._git("init", "-b", "main")
        self._git("commit", "--allow-empty", "-m", "first")
        inner = self.project / "a" / "b"
        inner.mkdir(parents=True)
        self.assertEqual(origin.place(inner), "servernaya/main")
        tree = self.root / "some-tree"
        self._git("worktree", "add", "-b", "team/fix-dns", str(tree))
        self.assertEqual(origin.place(tree), "servernaya/team/fix-dns")
        self._git("checkout", "--detach")
        self.assertRegex(origin.place(self.project), r"^servernaya/[0-9a-f]{7}$")

    def test_outside_git_the_directory_is_shown(self):
        self.assertEqual(origin.place(self.project), str(self.project))
        self.assertEqual(origin.place("/"), "/")

    def test_a_fifo_or_garbage_instead_of_git_files_is_ignored(self):
        git = self.project / ".git"
        os.mkfifo(git)
        self.assertEqual(origin.place(self.project), str(self.project))
        git.unlink()
        git.write_bytes(b"\xff\x00garbage")
        self.assertEqual(origin.place(self.project), str(self.project))
        git.write_bytes(b"gitdir: a\x00b")
        self.assertEqual(origin.place(self.project), str(self.project))


class AgentTests(unittest.TestCase):
    def _name_seen_by_child(self, argv0):
        # Not sys.executable inside the child: Python derives it from argv[0],
        # so it would be the real agent, started with "-c" and this text.
        code = (
            f"import subprocess; subprocess.run([{sys.executable!r}, '-c', "
            "'import os; from keepassbro import origin; "
            "print(origin.agent_name(os.getpid()))'])"
        )
        return subprocess.run(
            [argv0, "-c", code], executable=sys.executable,
            cwd=Path(__file__).parent.parent, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def test_closest_known_ancestor_is_named(self):
        for argv0, name in (("claude", "Claude"), ("/x/codex", "Codex"), ("agy", "Antigravity")):
            with self.subTest(argv0=argv0):
                self.assertEqual(self._name_seen_by_child(argv0), name)

    def test_missing_process_has_no_agent(self):
        self.assertIsNone(origin.agent_name(2**22 + 1))


if __name__ == "__main__":
    unittest.main()
