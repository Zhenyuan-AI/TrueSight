"""Behavioral & contract regression tests for deploy/install.sh, deploy/update.sh, and .release_receipt.json."""
from __future__ import annotations

import json
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts.build_release import build_release
from truesight import __version__

ROOT = Path(__file__).resolve().parent.parent


class TestInstallAndUpdate(unittest.TestCase):
    def test_install_sh_resolves_root_dir_and_probes_health(self) -> None:
        txt = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertIn('ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"', txt)
        self.assertIn('cd "$ROOT_DIR"', txt)
        self.assertIn("/health", txt)
        self.assertIn("exit 1", txt)

    def test_release_receipt_generated_and_packaged_in_tarball(self) -> None:
        archive_path, _, _ = build_release()
        receipt_file = ROOT / ".release_receipt.json"
        self.assertTrue(receipt_file.is_file())
        receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        self.assertEqual(receipt["project_id"], "truesight")
        self.assertEqual(receipt["version"], __version__)
        self.assertEqual(len(receipt["manifest_sha256"]), 64)

        with tarfile.open(archive_path, "r:gz") as tf:
            names = tf.getnames()
        self.assertTrue(any(n.endswith("/.release_receipt.json") for n in names))

    def test_update_sh_rejects_missing_or_mismatched_sha256(self) -> None:
        bash = shutil.which("bash")
        if not bash or "system32" in bash.lower():
            # On Windows without Git Bash / WSL Linux bash, verify script logic statically
            txt = (ROOT / "deploy" / "update.sh").read_text(encoding="utf-8")
            self.assertIn("SHA-256 mismatch", txt)
            self.assertIn("missing expected SHA-256", txt)
            self.assertIn("calc_sha256", txt)
            return

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_arch = td_path / "fake.tar.gz"
            fake_arch.write_bytes(b"not-a-real-tarball")

            # 1. Missing .sha256 and no --sha256 flag must exit non-zero
            r_miss = subprocess.run(
                [bash, str(ROOT / "deploy" / "update.sh"), str(fake_arch)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertIn("missing expected SHA-256", r_miss.stderr + r_miss.stdout)

            # 2. Mismatched --sha256 must exit non-zero before tar extraction
            r_bad = subprocess.run(
                [bash, str(ROOT / "deploy" / "update.sh"), str(fake_arch), "--sha256", "0" * 64],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("SHA-256 mismatch", r_bad.stderr + r_bad.stdout)


if __name__ == "__main__":
    unittest.main()
