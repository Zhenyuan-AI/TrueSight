"""Tests for URL normalization, shared cache privacy isolation, exit pool compliance, and metering."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from truesight.config import TrueSightConfig
from truesight.routing import ExitPoolRouter, POOL_DATACENTER, POOL_INTERNAL_MOBILE
from truesight.security import CallerIdentity
from truesight.storage import TrueSightStorage, normalize_url


class TestRoutingAndStorage(unittest.TestCase):
    def test_url_normalization_strips_tracking_and_fragment(self) -> None:
        u1 = "https://Example.COM:443/article/?b=2&utm_source=x&a=1#section"
        u2 = "https://example.com/article?a=1&b=2&spm=abc"
        self.assertEqual(normalize_url(u1), normalize_url(u2))

    def test_shared_cache_isolates_private_pages_and_meters_usage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = TrueSightStorage(Path(td) / "ts.db", cache_ttl_sec=3600)
            st.put_cached(
                "https://example.com/public?utm_source=test",
                "https://example.com/public",
                "Public Doc",
                "Hello world content",
                "L1",
                POOL_DATACENTER,
                "trafilatura",
                is_private=False,
            )
            hit = st.get_cached("https://example.com/public")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["title"], "Public Doc")

            st.put_cached(
                "https://example.com/private",
                "https://example.com/private",
                "Private Doc",
                "Sensitive session data",
                "L1",
                POOL_DATACENTER,
                "trafilatura",
                is_private=True,
            )
            self.assertIsNone(st.get_cached("https://example.com/private"))

            st.record_usage(
                key_id="bot1", tenant_type="internal", tool="web_search",
                layer="searxng", exit_pool=POOL_DATACENTER, cache_hit=False, ok=True, latency_ms=250.0,
            )
            summary = st.usage_summary(86400)
            self.assertEqual(summary["search_calls"], 1)
            self.assertEqual(summary["avg_search_ms"], 250.0)

    def test_commercial_tenant_cannot_use_internal_mobile_pool(self) -> None:
        cfg = TrueSightConfig(internal_mobile_proxy="http://127.0.0.1:1056")
        router = ExitPoolRouter(cfg)
        comm = CallerIdentity(key_id="cust_1", tenant_type="commercial", role="client")
        internal = CallerIdentity(key_id="bot_1", tenant_type="internal", role="member")

        with patch("truesight.routing._proxy_reachable", return_value=True):
            plan, err = router.resolve("https://www.bilibili.com/", "internal_mobile", comm)
            self.assertIsNone(plan)
            self.assertIn("compliance", err)

            auto_comm, err2 = router.resolve("https://www.bilibili.com/", "auto", comm)
            self.assertEqual(err2, "")
            self.assertEqual(auto_comm.primary_pool, POOL_DATACENTER)

            auto_int, err3 = router.resolve("https://www.bilibili.com/", "auto", internal)
            self.assertEqual(err3, "")
            self.assertEqual(auto_int.primary_pool, POOL_INTERNAL_MOBILE)


if __name__ == "__main__":
    unittest.main()
