"""Tests for 3-tier fetch funnel auto-upgrade, fetch_cached, and MCP dispatch."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from truesight.config import TrueSightConfig
from truesight.fetch_funnel import extract_clean_content, needs_js_upgrade
from truesight.mcp_server import TOOLS_SCHEMA, TrueSightApp
from truesight.search_engine import clean_search_url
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

    def test_clean_search_url_drops_malformed_google_redirects(self) -> None:
        self.assertEqual(clean_search_url("http:///url?opi=89978449&q=CAESgwEB"), "")
        self.assertEqual(
            clean_search_url("http:///url?q=https://example.com/page&sa=U"),
            "https://example.com/page",
        )
        self.assertEqual(
            clean_search_url("https://github.com/firecrawl/firegeo"),
            "https://github.com/firecrawl/firegeo",
        )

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
        self.assertEqual(
            names,
            {
                "web_search",
                "web_fetch",
                "fetch_cached",
                "browser_render",
                "batch_fetch",
                "site_map",
                "vertical_search",
                "list_verticals",
                "extract_structured",
                "search_mcp_status",
            },
        )

    def test_site_map_and_batch_fetch_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = TrueSightConfig(data_dir=Path(td))
            app = TrueSightApp(cfg)
            caller = CallerIdentity(key_id="master", tenant_type="internal", role="admin")

            sitemap_xml = (
                "<urlset><url><loc>https://docs.example.com/a</loc></url>"
                "<url><loc>https://other.com/ignore</loc></url></urlset>"
            )
            home_html = (
                '<html><body><a href="/b">B</a><a href="https://docs.example.com/a?utm_source=x">A</a>'
                '<a href="https://external.org/out">Out</a></body></html>'
            )

            def fake_get(url: str, proxy: str = ""):
                if url.endswith("/sitemap.xml"):
                    return 200, url, "application/xml", sitemap_xml, ""
                return 200, url, "text/html", home_html, ""

            with (
                patch("truesight.firecrawl_ops.is_safe_public_url", return_value=(True, "ok")),
                patch("truesight.fetch_funnel.is_safe_public_url", return_value=(True, "ok")),
                patch.object(app.funnel, "_safe_http_get", side_effect=fake_get),
            ):
                sm = app.dispatch_tool("site_map", {"url": "https://docs.example.com", "limit": 10}, caller)
                self.assertTrue(sm["ok"])
                self.assertIn("https://docs.example.com/a", sm["urls"])
                self.assertIn("https://docs.example.com/b", sm["urls"])
                self.assertFalse(any("other.com" in u or "external.org" in u for u in sm["urls"]))

                bf = app.dispatch_tool(
                    "batch_fetch",
                    {
                        "urls": [
                            "https://docs.example.com/a",
                            "https://docs.example.com/a?utm_source=dup",
                            "https://docs.example.com/b",
                        ]
                    },
                    caller,
                )
                self.assertTrue(bf["ok"])
                self.assertEqual(bf["total"], 2)
                self.assertEqual(bf["succeeded"], 2)

    def test_v112_security_isolation_and_funnel_edge_cases(self) -> None:
        from truesight.ui_api import build_health_payload, build_status_payload, handle_console_post

        with tempfile.TemporaryDirectory() as td:
            cfg = TrueSightConfig(data_dir=Path(td), internal_mobile_proxy="http://127.0.0.1:1056")
            app = TrueSightApp(cfg)
            comm_admin = CallerIdentity(key_id="comm_admin", tenant_type="commercial", role="admin")
            int_admin = CallerIdentity(key_id="master", tenant_type="internal", role="admin")

            # D1: Commercial admin cannot clear global cache
            code, res_clr = handle_console_post("/api/cache/clear", {}, comm_admin, app.search, app.funnel, app.storage)
            self.assertEqual(code, 403)
            self.assertFalse(res_clr["ok"])

            # D2/D3: /health hides stats/by_key; commercial status hides internal_mobile & other key_ids
            app.storage.record_usage(key_id="master", tenant_type="internal", tool="web_search", ok=True, latency_ms=50.0)
            h = build_health_payload(app.search)
            self.assertNotIn("stats", h)
            st_comm = build_status_payload(app.search, app.funnel, app.router, app.storage, caller=comm_admin, include_details=True)
            self.assertNotIn("internal_mobile", st_comm["exit_pools"])
            self.assertNotIn("tailscale_state", st_comm)
            self.assertEqual(st_comm["stats"]["by_key"], [])

            # D4: Cached datacenter entry must NOT bypass commercial compliance rejection for route=exit_node
            app.storage.put_cached(
                "https://example.com/a", "https://example.com/a", "A", "body " * 30,
                "L1", "datacenter", "trafilatura", is_private=False,
            )
            with patch("truesight.fetch_funnel.is_safe_public_url", return_value=(True, "ok")):
                r_bad = app.dispatch_tool("web_fetch", {"url": "https://example.com/a", "route": "exit_node"}, comm_admin)
                self.assertFalse(r_bad["ok"])
                self.assertIn("compliance", r_bad["error"])

                # P2-1: JS shell in auto mode with L2/L3 unconfigured must return ok=False and not cache
                js_shell = "<html><head><script>" + ("var x=1;" * 400) + "</script></head><body><div id='root'></div></body></html>"
                with patch.object(
                    app.funnel, "_safe_http_get",
                    return_value=(200, "https://spa2.example.com", "text/html", js_shell, ""),
                ):
                    r_js = app.dispatch_tool("web_fetch", {"url": "https://spa2.example.com"}, int_admin)
                    self.assertFalse(r_js["ok"])
                    self.assertIsNone(app.storage.get_cached("https://spa2.example.com", tenant_type="internal"))

                # P2-2: Invalid tier rejected cleanly
                r_tier = app.dispatch_tool("web_fetch", {"url": "https://example.com/a", "tier": "l9"}, int_admin)
                self.assertFalse(r_tier["ok"])
                r_br = app.dispatch_tool("browser_render", {"url": "https://example.com/a", "tier": "l1"}, int_admin)
                self.assertFalse(r_br["ok"])

    def test_microkernel_line_limit_under_500(self) -> None:
        pkg_dir = Path(__file__).resolve().parent.parent / "truesight"
        for p in pkg_dir.rglob("*.py"):
            lines = len(p.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(lines, 500, f"{p.name} exceeds 500-line microkernel limit ({lines})")


if __name__ == "__main__":
    unittest.main()
