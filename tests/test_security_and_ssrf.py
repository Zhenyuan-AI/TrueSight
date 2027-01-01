"""Security, SSRF, multi-tenant auth, and commercial hygiene tests."""
from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from truesight.config import TrueSightConfig
from truesight.fetch_funnel import FetchFunnel
from truesight.routing import ExitPoolRouter
from truesight.security import authenticate_bearer, is_safe_public_url
from truesight.storage import TrueSightStorage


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
            # Bare token without Bearer prefix must be rejected
            self.assertIsNone(authenticate_bearer("master_secret_token", cfg))
            self.assertIsNone(authenticate_bearer("comm_secret_token", cfg))

    def test_l1_l2_l3_block_302_redirect_to_private_ips_before_request(self) -> None:
        """Public URL returning 302 -> 127.0.0.1 / 169.254.169.254 / 100.64.x.x must be blocked before hitting target."""
        private_targets = (
            "http://127.0.0.1:8080/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/internal",
        )
        public_entry = "https://public.example.com/bounce"

        def fake_is_safe(url: str) -> tuple[bool, str]:
            if url.startswith("https://public.example.com"):
                return True, "ok"
            return is_safe_public_url(url)

        for target in private_targets:
            with tempfile.TemporaryDirectory() as td:
                cfg = TrueSightConfig(
                    data_dir=Path(td),
                    tier2_cdp_url="http://127.0.0.1:9222",
                    tier3_enabled=True,
                )
                funnel = FetchFunnel(cfg, ExitPoolRouter(cfg), TrueSightStorage(cfg.cache_db))

                requested_urls: list[str] = []

                class _FakeResp:
                    def __init__(self, code: int, loc: str = "") -> None:
                        self.status_code = code
                        self.headers = {"location": loc} if loc else {}
                        self.text = ""

                class _FakeHttpxClient:
                    def __init__(self, *a, **kw) -> None:
                        pass
                    def __enter__(self):
                        return self
                    def __exit__(self, *a):
                        return False
                    def get(self, url: str, **kw):
                        requested_urls.append(url)
                        if url == public_entry:
                            return _FakeResp(302, target)
                        raise AssertionError(f"SSRF leak! Requested private URL: {url}")
                    def post(self, url: str, **kw):
                        raise AssertionError(f"L2 sidecar must not be called when preflight blocked: {url}")

                with (
                    patch("truesight.fetch_funnel.cffi_requests", None),
                    patch("truesight.fetch_funnel.httpx.Client", _FakeHttpxClient),
                    patch("truesight.fetch_funnel.is_safe_public_url", side_effect=fake_is_safe),
                ):
                    # L1 must block before requesting target
                    st, _, _, _, err = funnel._safe_http_get(public_entry)
                    self.assertEqual(st, 0)
                    self.assertIn("SSRF", err)
                    self.assertEqual(requested_urls, [public_entry])

                    # L2 must block in preflight before POSTing to sidecar
                    res_l2 = funnel._render_tier2(public_entry)
                    self.assertFalse(res_l2["ok"])
                    self.assertIn("SSRF", res_l2["error"])

                    # L3 must block in preflight before launching browser
                    res_l3 = funnel._render_tier3(public_entry)
                    self.assertFalse(res_l3["ok"])
                    self.assertIn("SSRF", res_l3["error"])

    def test_l3_page_route_blocks_runtime_redirect_before_network_send(self) -> None:
        """Even if preflight passes, L3 page.route must abort any navigation/subresource to private IP."""
        with tempfile.TemporaryDirectory() as td:
            cfg = TrueSightConfig(data_dir=Path(td), tier3_enabled=True)
            funnel = FetchFunnel(cfg, ExitPoolRouter(cfg), TrueSightStorage(cfg.cache_db))

            aborted_urls: list[str] = []

            class _FakeRoute:
                def __init__(self, url: str, is_nav: bool) -> None:
                    self.request = types.SimpleNamespace(
                        url=url, is_navigation_request=lambda: is_nav
                    )
                def abort(self, reason: str = "") -> None:
                    aborted_urls.append(self.request.url)
                def continue_(self) -> None:
                    raise AssertionError(f"Private URL should never continue: {self.request.url}")

            class _FakePage:
                def __init__(self) -> None:
                    self._handler = None
                    self.url = "https://public.example.com/start"
                def route(self, pattern: str, handler) -> None:
                    self._handler = handler
                def goto(self, url: str, **kw):
                    assert self._handler is not None
                    # Simulate browser attempting to follow 302 -> metadata IP
                    self._handler(_FakeRoute("http://169.254.169.254/latest/meta-data/", True))
                    raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
                def wait_for_timeout(self, ms: int) -> None:
                    pass
                def content(self) -> str:
                    return ""
                def title(self) -> str:
                    return ""

            class _FakeBrowser:
                def new_page(self, **kw):
                    return _FakePage()
                def close(self) -> None:
                    pass

            class _FakePW:
                def __enter__(self):
                    return types.SimpleNamespace(chromium=types.SimpleNamespace(launch=lambda **kw: _FakeBrowser()))
                def __exit__(self, *a):
                    return False

            fake_mod = types.ModuleType("patchright.sync_api")
            fake_mod.sync_playwright = lambda: _FakePW()
            fake_pkg = types.ModuleType("patchright")
            fake_pkg.sync_api = fake_mod

            with (
                patch.dict(sys.modules, {"patchright": fake_pkg, "patchright.sync_api": fake_mod}),
                patch.object(funnel, "_preflight_redirect_chain", return_value=(True, "https://public.example.com/start", "")),
            ):
                res = funnel._render_tier3("https://public.example.com/start")
                self.assertFalse(res["ok"])
                self.assertIn("SSRF route guard", res["error"])
                self.assertEqual(aborted_urls, ["http://169.254.169.254/latest/meta-data/"])

    def test_dns_ip_pinning_and_preflight_fail_closed(self) -> None:
        """TK-A692FC: direct fetches must pin validated IP (no DNS rebinding TOCTOU) and preflight errors must fail-closed."""
        from truesight.safe_http import preflight_redirect_chain_fail_closed, single_hop_get

        captured: dict = {}

        class _CaptureHttpx:
            def __init__(self, *a, **kw) -> None:
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def get(self, url: str, **kw):
                captured["url"] = url
                captured["headers"] = kw.get("headers")
                captured["extensions"] = kw.get("extensions")
                return types.SimpleNamespace(status_code=200, headers={"content-type": "text/html"}, text="ok")

        with patch("truesight.safe_http.cffi_requests", None):
            st, _, _ = single_hop_get(
                "https://rebind.example.com/path",
                pinned_ip="93.184.216.34",
                timeout=5.0,
                proxy_url="",
                httpx_client_cls=_CaptureHttpx,
            )
        self.assertEqual(st, 200)
        self.assertEqual(captured["url"], "https://93.184.216.34/path")
        self.assertEqual(captured["headers"]["Host"], "rebind.example.com")
        self.assertEqual(captured["extensions"]["sni_hostname"], "rebind.example.com")

        # Preflight network exception MUST fail-closed (never return ok=True)
        class _FailHttpx:
            def __init__(self, *a, **kw) -> None:
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def get(self, url: str, **kw):
                raise RuntimeError("TLS handshake timeout")

        with patch("truesight.safe_http.cffi_requests", None):
            ok, _, _, err = preflight_redirect_chain_fail_closed(
                "https://flaky.example.com/",
                max_redirects=3,
                timeout=5.0,
                resolve_fn=lambda u: (True, "ok", "93.184.216.34"),
                httpx_client_cls=_FailHttpx,
            )
        self.assertFalse(ok)
        self.assertIn("fail-closed", err)

    def test_explicit_cffi_none_does_not_fallback_to_module_cffi(self) -> None:
        """TK-5A90C1: passing cffi_mod=None must explicitly disable cffi even when module cffi_requests is installed."""
        from truesight.safe_http import single_hop_get

        class _ExplodingCffi:
            @staticmethod
            def get(*a, **kw):
                raise AssertionError("module cffi_requests must not be called when cffi_mod=None")

        class _OkHttpx:
            def __init__(self, *a, **kw) -> None:
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def get(self, url: str, **kw):
                return types.SimpleNamespace(status_code=200, headers={"content-type": "text/plain"}, text="httpx-ok")

        with patch("truesight.safe_http.cffi_requests", _ExplodingCffi):
            st, _, txt = single_hop_get(
                "https://example.com/",
                pinned_ip="93.184.216.34",
                timeout=5.0,
                cffi_mod=None,
                httpx_client_cls=_OkHttpx,
            )
        self.assertEqual(st, 200)
        self.assertEqual(txt, "httpx-ok")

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
