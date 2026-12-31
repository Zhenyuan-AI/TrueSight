"""Tests for v1.2.0 vertical ecosystem search, zero-LLM structured extraction, and PWA /app routes."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from truesight.config import TrueSightConfig
from truesight.extract_ops import extract_structured_from_html
from truesight.mcp_server import TrueSightApp
from truesight.security import CallerIdentity
from truesight.ui_api import handle_console_get
from truesight.verticals import detect_platform, list_verticals


class TestV12VerticalsAndExtract(unittest.TestCase):
    def test_vertical_search_tags_platforms_and_filters_noise_farms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = TrueSightApp(TrueSightConfig(data_dir=Path(td)))
            caller = CallerIdentity(key_id="master", tenant_type="internal", role="admin")

            fake_search_res = {
                "ok": True,
                "query": "test",
                "count": 3,
                "latency_ms": 120.0,
                "engines_used": ["bing"],
                "results": [
                    {"title": "B站爆款", "url": "https://www.bilibili.com/video/BV1xx", "snippet": "good", "engine": "bing"},
                    {"title": "垃圾农场", "url": "https://www.360doc.com/content/123", "snippet": "spam", "engine": "bing"},
                    {"title": "知乎深度", "url": "https://zhuanlan.zhihu.com/p/999", "snippet": "deep", "engine": "bing"},
                ],
            }
            with patch.object(app.search, "search", return_value=fake_search_res):
                res = app.dispatch_tool("vertical_search", {"query": "AI变现", "vertical": "media_viral", "limit": 5}, caller)
                self.assertTrue(res["ok"])
                self.assertEqual(res["count"], 2)
                plats = [r["platform"] for r in res["results"]]
                self.assertEqual(plats, ["bilibili", "zhihu"])
                self.assertFalse(any("360doc.com" in r["url"] for r in res["results"]))

            bad = app.dispatch_tool("vertical_search", {"query": "x", "vertical": "nonexistent"}, caller)
            self.assertFalse(bad["ok"])
            self.assertEqual(detect_platform("https://mp.weixin.qq.com/s/abc"), "wechat")
            self.assertGreaterEqual(len(list_verticals()), 4)

    def test_extract_structured_parses_og_jsonld_tables_and_custom_schema(self) -> None:
        sample_html = """
        <html>
          <head>
            <title>Demo Product</title>
            <meta property="og:title" content="TrueSight Pro" />
            <meta name="description" content="Zero-LLM extractor" />
            <meta property="article:author" content="Engineering Team" />
            <script type="application/ld+json">
              {"@type": "Article", "datePublished": "2026-12-31", "author": {"name": "LD Author"}}
            </script>
          </head>
          <body>
            <h1>TrueSight Overview</h1>
            <p class="price-tag">¥199.00</p>
            <table><tr><th>Plan</th><th>Cost</th></tr><tr><td>Pro</td><td>$19</td></tr></table>
            <a href="/docs">Docs</a>
          </body>
        </html>
        """
        data = extract_structured_from_html(
            sample_html,
            "https://example.com/product",
            markdown="TrueSight Pro price ¥199.00",
            schema={
                "title": {},
                "published_at": {},
                "price_el": {"selector": ".price-tag"},
                "price_re": {"regex": r"¥\d+\.\d{2}"},
            },
        )
        self.assertEqual(data["title"], "TrueSight Pro")
        self.assertEqual(len(data["tables"]), 1)
        self.assertEqual(len(data["json_ld"]), 1)
        sf = data["schema_fields"]
        self.assertEqual(sf["title"], "TrueSight Pro")
        self.assertEqual(sf["published_at"], "2026-12-31")
        self.assertEqual(sf["price_el"], "¥199.00")
        self.assertEqual(sf["price_re"], "¥199.00")

    def test_extract_structured_blocks_ssrf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = TrueSightApp(TrueSightConfig(data_dir=Path(td)))
            caller = CallerIdentity(key_id="master", tenant_type="internal", role="admin")
            res = app.dispatch_tool("extract_structured", {"url": "http://127.0.0.1:8890/health"}, caller)
            self.assertFalse(res["ok"])
            self.assertIn("SSRF", res["error"])

    def test_pwa_app_and_manifest_routes_served(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = TrueSightApp(TrueSightConfig(data_dir=Path(td)))
            r_app = handle_console_get("/app", app.web_dir, None, app.search, app.funnel, app.router, app.storage)
            self.assertIsNotNone(r_app)
            self.assertEqual(r_app[0], 200)
            self.assertIn(b"#C8401F", r_app[2])

            r_mf = handle_console_get("/manifest.webmanifest", app.web_dir, None, app.search, app.funnel, app.router, app.storage)
            self.assertIsNotNone(r_mf)
            self.assertEqual(r_mf[0], 200)
            self.assertIn(b'"start_url": "/app"', r_mf[2])


if __name__ == "__main__":
    unittest.main()
