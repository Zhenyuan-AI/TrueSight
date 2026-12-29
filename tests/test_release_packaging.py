"""Tests for release_manifest.json contract and clean tarball packaging."""
from __future__ import annotations

import json
import tarfile
import unittest
from pathlib import Path

from scripts.build_release import build_release
from truesight import __version__

ROOT = Path(__file__).resolve().parent.parent


class TestReleasePackaging(unittest.TestCase):
    def test_release_manifest_schema_and_dimensions(self) -> None:
        m = json.loads((ROOT / "release_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m["project_id"], "truesight")
        self.assertEqual(m["display_name"], "TrueSight · 真瞳之眼")
        self.assertEqual(m["repo"], "Zhenyuan-AI/TrueSight")
        self.assertTrue(m["public_repo"])
        self.assertEqual(m["public_git_url"], "https://github.com/Zhenyuan-AI/TrueSight.git")
        self.assertEqual(m["version"], __version__)
        self.assertTrue(bool(m.get("entry_health_cmd")))
        dims = [d["id"] for d in m["test_dimensions"]]
        self.assertEqual(
            dims,
            ["install_upgrade", "search_funnel", "security_isolation", "cache_perf"],
        )

    def test_build_release_tarball_is_clean(self) -> None:
        archive_path, sha, count = build_release()
        self.assertTrue(archive_path.is_file())
        self.assertEqual(len(sha), 64)
        self.assertGreaterEqual(count, 15)
        with tarfile.open(archive_path, "r:gz") as tf:
            names = tf.getnames()
        for n in names:
            parts = n.split("/")
            self.assertNotIn(".git", parts)
            self.assertNotIn("__pycache__", parts)
            self.assertNotIn("data", parts)
            self.assertNotIn(".env", parts)
            self.assertNotIn(".mcp_token", parts)
            self.assertNotIn("settings.yml", parts)
        self.assertTrue(any(n.endswith("/deploy/update.sh") for n in names))
        self.assertTrue(any(n.endswith("/release_manifest.json") for n in names))


if __name__ == "__main__":
    unittest.main()
