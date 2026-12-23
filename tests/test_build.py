"""The file that ``make build`` produces, started the way users start it."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from keepassbro import __version__


_PROJECT_ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("make"), "needs make")
class BuildTests(unittest.TestCase):
    def test_built_file_reports_the_version_and_the_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(
                ["make", "build", f"BUILD={root}/build", f"DIST={root}/dist"],
                cwd=_PROJECT_ROOT,
                check=True,
                capture_output=True,
                timeout=60,
            )
            for arguments, status in (
                (("--version",), 0),
                (("ls",), 69),
                (("run", "--why", "x", "-e", "A=b/c", "--", "true"), 69),
                (("run", "--why", "x", "--", "true"), 2),
            ):
                with self.subTest(arguments=arguments):
                    result = subprocess.run(
                        [root / "dist/keepassbro.pyz", *arguments],
                        env={**os.environ, "KEEPASSBRO_SOCK": f"{root}/no.sock"},
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    if status == 0:
                        self.assertEqual(result.stdout, f"keepassbro {__version__}\n")

    def test_removed_directories_do_not_come_from_the_environment(self):
        for target in ("build", "clean"):
            result = subprocess.run(
                ["make", "-n", target],
                cwd=_PROJECT_ROOT,
                env={**os.environ, "BUILD": "/other/a", "DIST": "/other/b"},
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertIn('rm -rf "build" "dist"', result.stdout)
            self.assertNotIn("/other", result.stdout)
        result = subprocess.run(
            ["make", "-n", "clean", "BUILD="],
            cwd=_PROJECT_ROOT,
            capture_output=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
