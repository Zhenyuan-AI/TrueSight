"""Security, SSRF, multi-tenant auth, and commercial hygiene tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from truesight.config import TrueSightConfig
from truesight.security import authenticate_bearer, is_safe_public_url


class TestSecurityAndHygiene(unittest.TestCase):
    def test_ssrf_blocks_local_and_private_targets(self) -> None:
        for bad in (
            "http://127.0.0.1:8080/admin",
            "http://localhost/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/",
            "http://100.70.72.71/",
            "file:///etc/passwd",
            "ftp://example.com/a",
        ):
            ok, _ = is_safe_public_url(bad)
            self.assertFalse(ok, f"Expected SSRF guard to block {bad}")

    def test_multi_tenant_auth_separates_internal_and_commercial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok_file = root / ".mcp_token"
            tok_file.write_text("master_secret_token", encoding="utf-8")
            keys_file = root / "api_keys.json"
            keys_file.write_text(
                json.dumps(
                    [
                        {
                            "key_id": "cust_01",
                            "token": "comm_secret_token",
                            "tenant_type": "commercial",
                            "role": "client",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            cfg = TrueSightConfig(data_dir=root, token_file=tok_file, api_keys_file=keys_file)

            admin = authenticate_bearer("Bearer master_secret_token", cfg)
            self.assertIsNotNone(admin)
            self.assertTrue(admin.allow_internal_mobile_pool)

            comm = authenticate_bearer("Bearer comm_secret_token", cfg)
            self.assertIsNotNone(comm)
            self.assertEqual(comm.tenant_type, "commercial")
            self.assertFalse(comm.allow_internal_mobile_pool)

            self.assertIsNone(authenticate_bearer("Bearer wrong", cfg))

    def test_commercial_hygiene_zero_hardcoded_secrets_or_private_domains(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        forbidden = ("mylifeos.cv", "3.19.232.206", "3.134.0.221", "tms_")
        for p in repo_root.rglob("*"):
            if not p.is_file() or p.suffix not in (".py", ".yml", ".yaml", ".md", ".html", ".sh", ".example"):
                continue
            if p.name == "test_security_and_ssrf.py":
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for term in forbidden:
                self.assertNotIn(term, txt, f"Found forbidden hardcoded string {term!r} in {p}")


if __name__ == "__main__":
    unittest.main()
