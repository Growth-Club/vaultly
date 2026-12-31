"""Exercise source installer guards offline with a disposable executable."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from cli_version import version

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "apps/cli/install.sh"


class Installer(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.program = self.root / "install root/bin/vaultly"
        self.program.parent.mkdir(parents=True)
        self.env = dict(HOME=str(self.root), PATH=os.environ["PATH"], TMPDIR=str(self.root),
                        VAULTLY_BIN_DIR=str(self.program.parent), VAULTLY_BUILD_CACHE=str(self.root))
        pin = ROOT / "scripts/blood/sdk.sha256"
        for item in pin.read_text().splitlines():
            # A corrupt cache must abort before downloads or installation.
            (self.root / item.split()[1]).write_bytes(b"invalid")

    def run_installer(self, expected, *, success=False, force=False):
        original = self.program.read_bytes()
        env = self.env.copy()
        if force:
            env["VAULTLY_FORCE_REINSTALL"] = "1"
        run = subprocess.run(["bash", INSTALLER], cwd=self.root, env=env,
                             text=True, capture_output=True, timeout=30)
        self.assertEqual(run.returncode == 0, success, run.stderr)
        self.assertIn(expected, run.stdout + run.stderr)
        self.assertEqual(self.program.read_bytes(), original)
        self.assertFalse(list(self.root.glob("vaultly-build.*")))

    def stub(self, text):
        self.program.write_text(f"#!/bin/sh\ntest \"$1\" = version || exit 1\necho '{text}'\n")
        self.program.chmod(0o700)

    def test_preserve_existing_program_on_failure(self):
        self.stub(version())
        self.run_installer("already installed", success=True)
        self.stub("99999.0.0")
        self.run_installer("Refusing to downgrade")
        self.stub("unknown")
        self.run_installer("Cannot determine")
        self.run_installer("Checksum failed", force=True)

    def test_reject_symlinks_even_when_forced(self):
        self.stub(version())
        saved = self.program.rename(self.root / "original")
        self.program.symlink_to(saved)
        self.run_installer("Refusing to replace", force=True)
        self.assertTrue(self.program.is_symlink())


if __name__ == "__main__":
    unittest.main()
