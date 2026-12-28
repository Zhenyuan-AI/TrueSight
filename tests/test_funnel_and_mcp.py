"""Tests for 3-tier fetch funnel auto-upgrade, fetch_cached, and MCP dispatch."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from truesight.config import TrueSightConfig
from truesight.fetch_funnel import extract_clean_content, needs_js_upgrade
from truesight.mcp_server import TOOLS_SCHEMA, TrueSightApp
from truesight.security import CallerIdentity


class TestFunnelAndMcp(unittest.TestCase):
    def test_js_upgrade_heuristic(self) -> None:
        self.assertTrue(needs_js_upgrade(403, "<html>Just a moment...</html>", ""))
        self.assertTrue(needs_js_upgrade(200, "<html>" + ("x" * 2000) + "</html>", "short"))
        self.assertFalse(needs_js_upgrade(200, "<html><body>ok</body></html>", "a" * 300))

    def test_raw_json_not_mangled(self) -> None:
        title, body, ext = extract_clean_content('{"ok": true}', "application/json", "https://api.example.com")
        self.assertEqual(ext, "raw")
        self.assertEqual(body, '{"ok": true}')

    def test_funnel_auto_upgrades_from_l1_to_l2_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = TrueSightConfig(data_dir=Path(td), tier2_cdp_url="http://127.0.0.1:9222")
            app = TrueSightApp(cfg)
            caller = CallerIdentity(key_id="master", tenant_type="internal", role="admin")

            with (
                patch("truesight.fetch_funnel.is_safe_public_url", return_value=(True, "ok")),
                patch.object(app.funnel, "_safe_http_get", return_value=(403, "https://spa.example.com", "text/html", "Just a moment...", "")),
                patch.object(
                    app.funnel,
                    "_render_tier2",
                    return_value={
                        "ok": True,
                        "final_url": "https://spa.example.com",
                        "status": 200,
                        "title": "SPA Title",
                        "content": "Rendered full article body " * 20,
                        "extractor": "L2:obscura/trafilatura",
                        "layer_used": "L2",
                    },
                ),
            ):
                res = app.dispatch_tool("web_fetch", {"url": "https://spa.example.com"}, caller)
                self.assertTrue(res["ok"])
                self.assertEqual(res["layer_used"], "L2")
                self.assertIn("content_sha256", res)

                cached = app.dispatch_tool("fetch_cached", {"url": "https://spa.example.com?utm_source=bot"}, caller)
                self.assertTrue(cached["ok"])
                self.assertTrue(cached["cached"])
                self.assertEqual(cached["title"], "SPA Title")

    def test_mcp_tool_schema_complete(self) -> None:
        names = {t["name"] for t in TOOLS_SCHEMA}
        self.assertEqual(names, {"web_search", "web_fetch", "fetch_cached", "browser_render", "search_mcp_status"})

    def test_microkernel_line_limit_under_500(self) -> None:
        pkg_dir = Path(__file__).resolve().parent.parent / "truesight"
        for p in pkg_dir.rglob("*.py"):
            lines = len(p.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(lines, 500, f"{p.name} exceeds 500-line microkernel limit ({lines})")


if __name__ == "__main__":
    unittest.main()
