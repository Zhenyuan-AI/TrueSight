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
    def test_url_normalization_strips_tracking_and_preserves_business_semantics(self) -> None:
        # Pure ad-tracking params & fragments are stripped
        u1 = "https://Example.COM:443/article?b=2&utm_source=x&a=1#section"
        u2 = "https://example.com/article?a=1&b=2&spm=abc&fbclid=zzz"
        self.assertEqual(normalize_url(u1), normalize_url(u2))

        # Generic business params `source` and `ref` MUST NOT collide
        self.assertNotEqual(
            normalize_url("https://example.com/item?source=a"),
            normalize_url("https://example.com/item?source=b"),
        )
        self.assertNotEqual(
            normalize_url("https://example.com/repo?ref=main"),
            normalize_url("https://example.com/repo?ref=dev"),
        )
        # Blank query value `?id=` MUST NOT collide with no-query URL
        self.assertNotEqual(
            normalize_url("https://example.com/item?id="),
            normalize_url("https://example.com/item"),
        )
        # Trailing slash MUST remain distinct
        self.assertNotEqual(
            normalize_url("https://example.com/docs/"),
            normalize_url("https://example.com/docs"),
        )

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
            st.record_usage(
                key_id="cust_01", tenant_type="commercial", tool="web_fetch",
                layer="L1", exit_pool=POOL_DATACENTER, cache_hit=True, ok=True, latency_ms=12.0, chars=500,
            )
            summary = st.usage_summary(86400)
            self.assertEqual(summary["search_calls"], 1)
            self.assertEqual(summary["avg_search_ms"], 250.0)
            by_key = {row["key_id"]: row for row in summary["by_key"]}
            self.assertIn("bot1", by_key)
            self.assertIn("cust_01", by_key)
            self.assertEqual(by_key["bot1"]["search_calls"], 1)
            self.assertEqual(by_key["cust_01"]["cache_hits"], 1)
            self.assertEqual(by_key["cust_01"]["total_chars"], 500)

    def test_commercial_tenant_cannot_read_internal_mobile_cached_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = TrueSightStorage(Path(td) / "ts.db", cache_ttl_sec=3600)
            url = "https://www.bilibili.com/video/BV123"
            st.put_cached(
                url, url, "Mobile Fetch", "Content via personal SIM",
                "L1", POOL_INTERNAL_MOBILE, "trafilatura", is_private=False,
            )
            # Internal caller may read internal_mobile cache
            int_hit = st.get_cached(url, tenant_type="internal")
            self.assertIsNotNone(int_hit)
            self.assertEqual(int_hit["exit_pool"], POOL_INTERNAL_MOBILE)

            # Commercial caller MUST NOT read internal_mobile cache
            comm_hit = st.get_cached(url, tenant_type="commercial")
            self.assertIsNone(comm_hit)

            # Once datacenter entry exists, commercial reads datacenter while internal stays isolated
            st.put_cached(
                url, url, "DC Fetch", "Content via datacenter",
                "L1", POOL_DATACENTER, "trafilatura", is_private=False,
            )
            comm_hit2 = st.get_cached(url, tenant_type="commercial")
            self.assertIsNotNone(comm_hit2)
            self.assertEqual(comm_hit2["exit_pool"], POOL_DATACENTER)

            # Commercial recent_cache must never expose internal_mobile entries
            comm_list = st.list_recent_cache(25, tenant_type="commercial")
            self.assertTrue(all("internal_mobile" not in str(x.get("exit_pool")) for x in comm_list))

            # max_age_sec <= 0 or cache_ttl_sec <= 0 must NEVER return stale cache
            self.assertIsNone(st.get_cached(url, max_age_sec=0, tenant_type="commercial"))
            self.assertIsNone(st.get_cached(url, max_age_sec=-5, tenant_type="commercial"))
            st_zero = TrueSightStorage(Path(td) / "ts.db", cache_ttl_sec=0)
            self.assertIsNone(st_zero.get_cached(url, tenant_type="commercial"))

    def test_private_evicts_existing_cache_and_sensitive_urls_never_cached(self) -> None:
        from truesight.storage import has_sensitive_url_parts

        with tempfile.TemporaryDirectory() as td:
            st = TrueSightStorage(Path(td) / "ts.db", cache_ttl_sec=3600)
            u = "https://example.com/doc/42"
            st.put_cached(u, u, "Public", "Public content", "L1", POOL_DATACENTER, "trafilatura", is_private=False)
            self.assertIsNotNone(st.get_cached(u, tenant_type="commercial"))

            # Marking same URL private must evict prior shared cache entry
            st.put_cached(u, u, "Private", "Secret content", "L1", POOL_DATACENTER, "trafilatura", is_private=True)
            self.assertIsNone(st.get_cached(u, tenant_type="commercial"))
            self.assertIsNone(st.get_cached(u, tenant_type="internal"))

            # Sensitive query params & userinfo must never enter shared cache
            for bad_url in (
                "https://example.com/file?token=secret123",
                "https://example.com/file?X-Amz-Signature=deadbeef",
                "https://example.com/api?x-api-key=abc123",
                "https://example.com/api?api-key=abc123",
                "https://example.com/api?authorization=BearerXYZ",
                "https://example.com/verify?otp=654321",
                "https://example.com/login?pass=hunter2",
                "https://user:pass@example.com/private",
            ):
                self.assertTrue(has_sensitive_url_parts(bad_url), f"Expected sensitive: {bad_url}")
                st.put_cached(bad_url, bad_url, "T", "Body", "L1", POOL_DATACENTER, "trafilatura", is_private=False)
                self.assertIsNone(st.get_cached(bad_url, tenant_type="commercial"))
                self.assertIsNone(st.get_cached(bad_url, tenant_type="internal"))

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
