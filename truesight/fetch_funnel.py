"""Three-tier cost-aware fetch & render funnel: L1 static -> L2 Obscura JS -> L3 Patchright."""
from __future__ import annotations

import base64
import threading
import time
import urllib.parse
from typing import Any

import httpx

from truesight.config import TrueSightConfig
from truesight.content_extract import extract_clean_content, needs_js_upgrade, trafilatura
from truesight.routing import ExitPoolRouter
from truesight.security import CallerIdentity, is_safe_public_url
from truesight.storage import TrueSightStorage

try:
    from curl_cffi import requests as cffi_requests
except Exception:
    cffi_requests = None


class FetchFunnel:
    """Cost-aware 3-tier web fetch & render engine with strict SSRF and cache isolation."""

    def __init__(
        self, cfg: TrueSightConfig, router: ExitPoolRouter, storage: TrueSightStorage
    ) -> None:
        self.cfg = cfg
        self.router = router
        self.storage = storage
        self._tier3_sem = threading.Semaphore(cfg.tier3_max_concurrency)

    def tier_capabilities(self) -> dict[str, Any]:
        t3_pkg = False
        if self.cfg.tier3_enabled:
            try:
                import patchright  # noqa: F401
                t3_pkg = True
            except Exception:
                try:
                    import playwright  # noqa: F401
                    t3_pkg = True
                except Exception:
                    t3_pkg = False
        return {
            "L1_static": {
                "ready": True,
                "tls_impersonation": cffi_requests is not None,
                "trafilatura": trafilatura is not None,
            },
            "L2_light_browser": {
                "engine": self.cfg.tier2_engine_name,
                "configured": bool(self.cfg.tier2_cdp_url),
            },
            "L3_heavy_antibot": {
                "enabled": self.cfg.tier3_enabled,
                "ready": t3_pkg,
                "max_concurrency": self.cfg.tier3_max_concurrency,
            },
        }

    def _safe_http_get(self, raw_url: str, proxy_url: str = "") -> tuple[int, str, str, str, str]:
        current = raw_url
        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        for _ in range(self.cfg.max_redirects + 1):
            ok, reason = is_safe_public_url(current)
            if not ok:
                return 0, current, "", "", reason
            try:
                if cffi_requests is not None:
                    resp = cffi_requests.get(
                        current,
                        impersonate="chrome",
                        timeout=self.cfg.request_timeout_sec,
                        allow_redirects=False,
                        proxies=proxies,
                    )
                    status = int(resp.status_code)
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    text = resp.text
                else:
                    with httpx.Client(
                        timeout=self.cfg.request_timeout_sec,
                        follow_redirects=False,
                        proxy=proxy_url or None,
                    ) as client:
                        resp = client.get(current, headers={"User-Agent": "Mozilla/5.0"})
                        status = int(resp.status_code)
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        text = resp.text
            except Exception as exc:
                return 0, current, "", "", f"request failed: {exc}"
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                current = urllib.parse.urljoin(current, headers["location"].strip())
                continue
            return status, current, headers.get("content-type", ""), text, ""
        return 0, current, "", "", f"too many redirects (>{self.cfg.max_redirects})"

    def _preflight_redirect_chain(self, raw_url: str, proxy_url: str = "") -> tuple[bool, str, str]:
        """Resolve and SSRF-validate every HTTP redirect hop BEFORE invoking L2/L3 browsers.

        Returns (ok, resolved_safe_url, error_reason).
        """
        current = raw_url
        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        for _ in range(self.cfg.max_redirects + 1):
            ok, reason = is_safe_public_url(current)
            if not ok:
                return False, current, f"redirect blocked: {reason}"
            try:
                if cffi_requests is not None:
                    resp = cffi_requests.get(
                        current,
                        impersonate="chrome",
                        timeout=min(self.cfg.request_timeout_sec, 10.0),
                        allow_redirects=False,
                        proxies=proxies,
                    )
                    status = int(resp.status_code)
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                else:
                    with httpx.Client(
                        timeout=min(self.cfg.request_timeout_sec, 10.0),
                        follow_redirects=False,
                        proxy=proxy_url or None,
                    ) as client:
                        resp = client.get(current, headers={"User-Agent": "Mozilla/5.0"})
                        status = int(resp.status_code)
                        headers = {k.lower(): v for k, v in resp.headers.items()}
            except Exception:
                # Non-redirect network/TLS quirks are left to L2/L3 (which still enforce post/route guards)
                return True, current, ""
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                nxt = urllib.parse.urljoin(current, headers["location"].strip())
                nxt_ok, nxt_reason = is_safe_public_url(nxt)
                if not nxt_ok:
                    return False, nxt, f"redirect blocked before browser request: {nxt_reason}"
                current = nxt
                continue
            return True, current, ""
        return False, current, f"too many redirects (>{self.cfg.max_redirects})"

    def _render_tier2(
        self, raw_url: str, proxy_url: str = "", screenshot: bool = False
    ) -> dict[str, Any]:
        """Tier-2 lightweight browser adapter (Obscura HTTP/CDP bridge) with pre- & post-hop SSRF guards."""
        if not self.cfg.tier2_cdp_url:
            return {"ok": False, "error": "tier2 lightweight browser endpoint not configured"}
        pre_ok, safe_url, pre_err = self._preflight_redirect_chain(raw_url, proxy_url=proxy_url)
        if not pre_ok:
            return {"ok": False, "error": pre_err, "layer_used": "L2"}
        endpoint = self.cfg.tier2_cdp_url.rstrip("/")
        try:
            with httpx.Client(timeout=self.cfg.request_timeout_sec) as client:
                r = client.post(
                    f"{endpoint}/render",
                    json={
                        "url": safe_url,
                        "screenshot": bool(screenshot),
                        "follow_redirects": False,
                        "block_private_ips": True,
                    },
                )
                r.raise_for_status()
                data = r.json()
            for hop in data.get("redirect_chain") or []:
                h_ok, h_reason = is_safe_public_url(str(hop))
                if not h_ok:
                    return {"ok": False, "error": f"L2 redirect blocked: {h_reason}", "layer_used": "L2"}
            final_url = str(data.get("final_url") or safe_url)
            f_ok, f_reason = is_safe_public_url(final_url)
            if not f_ok:
                return {"ok": False, "error": f"L2 final_url blocked: {f_reason}", "layer_used": "L2"}
            html = str(data.get("html") or "")
            title, clean_md, extractor = extract_clean_content(html, "text/html", final_url)
            out: dict[str, Any] = {
                "ok": True,
                "final_url": final_url,
                "status": int(data.get("status") or 200),
                "title": str(data.get("title") or title),
                "content": str(data.get("markdown") or clean_md),
                "extractor": f"L2:{self.cfg.tier2_engine_name}/{extractor}",
                "layer_used": "L2",
            }
            if screenshot and data.get("screenshot_b64"):
                out["screenshot_b64"] = str(data["screenshot_b64"])
            return out
        except Exception as exc:
            return {"ok": False, "error": f"L2 render failed: {exc}", "layer_used": "L2"}

    def _render_tier3(
        self, raw_url: str, proxy_url: str = "", screenshot: bool = False
    ) -> dict[str, Any]:
        """Tier-3 anti-bot headless browser with pre-flight + per-request page.route SSRF interception."""
        if not self.cfg.tier3_enabled:
            return {"ok": False, "error": "tier3 heavy browser is disabled by config", "layer_used": "L3"}
        pre_ok, safe_url, pre_err = self._preflight_redirect_chain(raw_url, proxy_url=proxy_url)
        if not pre_ok:
            return {"ok": False, "error": pre_err, "layer_used": "L3"}
        if not self._tier3_sem.acquire(timeout=10.0):
            return {"ok": False, "error": "tier3 browser busy (concurrency limit reached)", "layer_used": "L3"}
        try:
            try:
                from patchright.sync_api import sync_playwright
                engine = "patchright"
            except Exception:
                from playwright.sync_api import sync_playwright
                engine = "playwright"

            launch_kw: dict[str, Any] = {"headless": True}
            if proxy_url:
                launch_kw["proxy"] = {"server": proxy_url}
            blocked_nav_reason: list[str] = []

            def _ssrf_route_guard(route: Any) -> None:
                req_url = str(getattr(route.request, "url", "") or "")
                is_nav = bool(getattr(route.request, "is_navigation_request", lambda: False)())
                if req_url.startswith(("data:", "blob:", "about:")):
                    route.continue_()
                    return
                ok_u, why = is_safe_public_url(req_url)
                if not ok_u:
                    if is_nav and not blocked_nav_reason:
                        blocked_nav_reason.append(f"SSRF route guard blocked navigation: {why}")
                    route.abort("blockedbyclient")
                    return
                route.continue_()

            with sync_playwright() as p:
                browser = p.chromium.launch(**launch_kw)
                try:
                    page = browser.new_page(viewport={"width": 1280, "height": 800})
                    page.route("**/*", _ssrf_route_guard)
                    try:
                        resp = page.goto(
                            safe_url,
                            wait_until="domcontentloaded",
                            timeout=int(self.cfg.tier3_timeout_sec * 1000),
                        )
                    except Exception as nav_exc:
                        if blocked_nav_reason:
                            return {"ok": False, "error": blocked_nav_reason[0], "layer_used": "L3"}
                        raise nav_exc
                    if blocked_nav_reason:
                        return {"ok": False, "error": blocked_nav_reason[0], "layer_used": "L3"}
                    page.wait_for_timeout(1200)
                    final_url = page.url
                    f_ok, f_reason = is_safe_public_url(final_url)
                    if not f_ok:
                        return {"ok": False, "error": f"redirect blocked: {f_reason}", "layer_used": "L3"}
                    html = page.content()
                    title = page.title() or ""
                    status = int(resp.status) if resp else 200
                    shot_b64 = ""
                    if screenshot:
                        shot_b64 = base64.b64encode(page.screenshot(full_page=False)).decode("ascii")
                finally:
                    browser.close()
            t_ext, clean_md, extractor = extract_clean_content(html, "text/html", final_url)
            out: dict[str, Any] = {
                "ok": status < 400,
                "final_url": final_url,
                "status": status,
                "title": title or t_ext,
                "content": clean_md,
                "extractor": f"L3:{engine}/{extractor}",
                "layer_used": "L3",
            }
            if shot_b64:
                out["screenshot_b64"] = shot_b64
            if status >= 400:
                out["error"] = f"HTTP {status}"
            return out
        except Exception as exc:
            return {"ok": False, "error": f"L3 render failed: {exc}", "layer_used": "L3"}
        finally:
            self._tier3_sem.release()

    def fetch_cached(
        self, caller: CallerIdentity, url: str, max_chars: int = 12000, max_age_sec: int | None = None
    ) -> dict[str, Any]:
        """Zero-network shared cache read for multi-agent deduplication."""
        t0 = time.perf_counter()
        cap = max(500, min(int(max_chars or 12000), 40000))
        hit = self.storage.get_cached(url, max_age_sec=max_age_sec, tenant_type=caller.tenant_type)
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        if not hit:
            self.storage.record_usage(
                key_id=caller.key_id, tenant_type=caller.tenant_type,
                tool="fetch_cached", cache_hit=False, ok=False, latency_ms=latency_ms,
            )
            return {"ok": False, "cached": False, "error": "cache miss"}
        self.storage.record_usage(
            key_id=caller.key_id, tenant_type=caller.tenant_type,
            tool="fetch_cached", layer=hit["layer_used"], exit_pool=hit["exit_pool"],
            cache_hit=True, ok=True, latency_ms=latency_ms, chars=len(hit["content"][:cap]),
        )
        return {
            "ok": True,
            "url": url,
            "final_url": hit["final_url"],
            "title": hit["title"],
            "content_sha256": hit["content_sha256"],
            "layer_used": hit["layer_used"],
            "exit_pool": hit["exit_pool"],
            "extractor": hit["extractor"],
            "fetched_at": hit["fetched_at"],
            "source_trust": "external_unverified",
            "cached": True,
            "latency_ms": latency_ms,
            "content": hit["content"][:cap],
        }

    def fetch(
        self,
        caller: CallerIdentity,
        url: str,
        max_chars: int = 12000,
        bypass_cache: bool = False,
        route: str = "auto",
        tier: str = "auto",
        is_private: bool = False,
        screenshot: bool = False,
    ) -> dict[str, Any]:
        raw_url = str(url or "").strip()
        ok, reason = is_safe_public_url(raw_url)
        if not ok:
            return {"ok": False, "url": raw_url, "error": reason}
        cap = max(500, min(int(max_chars or 12000), 40000))
        tier_mode = str(tier or "auto").strip().lower()
        if tier_mode not in ("auto", "l1", "l2", "l3"):
            return {"ok": False, "url": raw_url, "error": f"invalid tier: {tier_mode}"}
        t0 = time.perf_counter()

        # Resolve compliant exit pool BEFORE cache lookup so forbidden routes are never bypassed by cache
        plan, plan_err = self.router.resolve(raw_url, route, caller)
        if plan is None:
            return {"ok": False, "url": raw_url, "error": plan_err}

        if not bypass_cache and not is_private and not screenshot and tier_mode in ("auto", "l1"):
            hit = self.storage.get_cached(raw_url, tenant_type=caller.tenant_type)
            if hit and (tier_mode != "l1" or str(hit.get("layer_used") or "").upper() == "L1"):
                latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                self.storage.record_usage(
                    key_id=caller.key_id, tenant_type=caller.tenant_type,
                    tool="web_fetch", layer=hit["layer_used"], exit_pool=hit["exit_pool"],
                    cache_hit=True, ok=True, latency_ms=latency_ms, chars=len(hit["content"][:cap]),
                )
                return {
                    "ok": True,
                    "url": raw_url,
                    "final_url": hit["final_url"],
                    "title": hit["title"],
                    "content_sha256": hit["content_sha256"],
                    "layer_used": hit["layer_used"],
                    "route_used": hit["exit_pool"],
                    "extractor": hit["extractor"],
                    "source_trust": "external_unverified",
                    "cached": True,
                    "latency_ms": latency_ms,
                    "content": hit["content"][:cap],
                }

        # Direct Tier-2 / Tier-3 requests
        if tier_mode == "l2":
            res = self._render_tier2(raw_url, proxy_url=plan.primary_proxy, screenshot=screenshot)
            return self._finalize(caller, raw_url, res, plan.primary_pool, cap, is_private, t0, "browser_render")
        if tier_mode == "l3":
            res = self._render_tier3(raw_url, proxy_url=plan.primary_proxy, screenshot=screenshot)
            return self._finalize(caller, raw_url, res, plan.primary_pool, cap, is_private, t0, "browser_render")

        # L1 static attempt with compliant exit-pool fallback
        status, final_url, ctype, body, err = self._safe_http_get(raw_url, plan.primary_proxy)
        used_pool = plan.primary_pool
        if (err or status in (403, 429, 451)) and plan.fallback_pool:
            f_st, f_url, f_ct, f_body, f_err = self._safe_http_get(raw_url, plan.fallback_proxy)
            if not f_err and f_st < 400:
                status, final_url, ctype, body, err = f_st, f_url, f_ct, f_body, f_err
                used_pool = f"{plan.fallback_pool}_fallback"

        title, clean_md, extractor = ("", "", "none") if err else extract_clean_content(body, ctype, final_url)

        # Automatic funnel upgrade when in auto mode
        js_upgrade_needed = (not err) and needs_js_upgrade(status, body, clean_md)
        if tier_mode == "auto" and (err or js_upgrade_needed):
            if self.cfg.tier2_cdp_url:
                t2 = self._render_tier2(raw_url, proxy_url=plan.primary_proxy, screenshot=screenshot)
                if t2.get("ok"):
                    return self._finalize(caller, raw_url, t2, used_pool, cap, is_private, t0, "web_fetch")
            if self.cfg.tier3_enabled:
                t3 = self._render_tier3(raw_url, proxy_url=plan.primary_proxy, screenshot=screenshot)
                if t3.get("ok"):
                    return self._finalize(caller, raw_url, t3, used_pool, cap, is_private, t0, "web_fetch")
            if js_upgrade_needed and status < 400:
                return self._finalize(
                    caller, raw_url,
                    {
                        "ok": False,
                        "final_url": final_url,
                        "status": status,
                        "layer_used": "L1",
                        "js_required": True,
                        "error": "JS-rendered or anti-bot shell detected; L2/L3 browser unavailable or failed",
                    },
                    used_pool, cap, is_private, t0, "web_fetch",
                )

        if err:
            return self._finalize(
                caller, raw_url, {"ok": False, "error": err, "layer_used": "L1"},
                used_pool, cap, is_private, t0, "web_fetch",
            )
        if status >= 400:
            return self._finalize(
                caller, raw_url,
                {"ok": False, "final_url": final_url, "status": status, "error": f"HTTP {status}", "layer_used": "L1"},
                used_pool, cap, is_private, t0, "web_fetch",
            )

        res = {
            "ok": True,
            "final_url": final_url,
            "status": status,
            "title": title,
            "content": clean_md,
            "extractor": extractor,
            "layer_used": "L1",
        }
        return self._finalize(caller, raw_url, res, used_pool, cap, is_private, t0, "web_fetch")

    def _finalize(
        self,
        caller: CallerIdentity,
        raw_url: str,
        res: dict[str, Any],
        exit_pool: str,
        cap: int,
        is_private: bool,
        t0: float,
        tool_name: str,
    ) -> dict[str, Any]:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        layer = str(res.get("layer_used") or "L1")
        if not res.get("ok"):
            self.storage.record_usage(
                key_id=caller.key_id, tenant_type=caller.tenant_type,
                tool=tool_name, layer=layer, exit_pool=exit_pool,
                cache_hit=False, ok=False, latency_ms=latency_ms,
            )
            return {
                "ok": False,
                "url": raw_url,
                "final_url": res.get("final_url", raw_url),
                "status": res.get("status", 0),
                "layer_used": layer,
                "route_used": exit_pool,
                "latency_ms": latency_ms,
                "error": str(res.get("error") or "fetch failed"),
            }

        content = str(res.get("content") or "")
        final_url = str(res.get("final_url") or raw_url)
        title = str(res.get("title") or "")
        extractor = str(res.get("extractor") or "unknown")
        digest = self.storage.put_cached(
            raw_url=raw_url,
            final_url=final_url,
            title=title,
            content=content,
            layer_used=layer,
            exit_pool=exit_pool,
            extractor=extractor,
            is_private=is_private,
        )
        self.storage.record_usage(
            key_id=caller.key_id, tenant_type=caller.tenant_type,
            tool=tool_name, layer=layer, exit_pool=exit_pool,
            cache_hit=False, ok=True, latency_ms=latency_ms, chars=len(content[:cap]),
        )
        out: dict[str, Any] = {
            "ok": True,
            "url": raw_url,
            "final_url": final_url,
            "status": int(res.get("status") or 200),
            "title": title,
            "content_sha256": digest,
            "layer_used": layer,
            "route_used": exit_pool,
            "extractor": extractor,
            "source_trust": "external_unverified",
            "private": bool(is_private),
            "cached": False,
            "latency_ms": latency_ms,
            "content": content[:cap],
        }
        if res.get("screenshot_b64"):
            out["screenshot_b64"] = res["screenshot_b64"]
        return out
