"""Three-tier cost-aware fetch & render funnel: L1 static -> L2 Obscura JS -> L3 Patchright."""
from __future__ import annotations

import base64
import threading
import time
import urllib.parse
from typing import Any

import httpx
from bs4 import BeautifulSoup

try:
    from markdownify import markdownify as md
except Exception:
    md = None

from truesight.config import TrueSightConfig
from truesight.routing import ExitPoolRouter
from truesight.security import CallerIdentity, is_safe_public_url
from truesight.storage import TrueSightStorage

try:
    from curl_cffi import requests as cffi_requests
except Exception:
    cffi_requests = None

try:
    import trafilatura
except Exception:
    trafilatura = None

CHALLENGE_MARKERS = (
    "just a moment...",
    "cf-browser-verification",
    "checking your browser",
    "enable javascript and cookies",
    "verify you are human",
    "ddos-guard",
)


def extract_clean_content(html: str, content_type: str, final_url: str) -> tuple[str, str, str]:
    """Return (title, markdown_content, extractor_name)."""
    ct = (content_type or "").lower()
    if any(k in ct for k in ("application/json", "text/plain", "text/markdown", "application/xml", "text/xml")):
        return "", html.strip()[:40000], "raw"

    soup = BeautifulSoup(html, "html.parser")
    title = (soup.title.string or "").strip()[:200] if soup.title and soup.title.string else ""

    if trafilatura is not None:
        try:
            extracted = trafilatura.extract(
                html,
                url=final_url,
                output_format="markdown",
                include_links=True,
                include_tables=True,
                favor_precision=False,
            )
            if extracted and len(extracted.strip()) >= 120:
                return title, extracted.strip()[:40000], "trafilatura"
        except Exception:
            pass

    for tag in soup(["script", "style", "noscript", "svg", "iframe", "nav", "header", "footer", "aside", "form"]):
        tag.decompose()
    main_node = soup.find("article") or soup.find("main") or soup.body or soup
    if md is not None:
        text_md = md(str(main_node), heading_style="ATX", strip=["img"]).strip()
    else:
        text_md = main_node.get_text("\n", strip=True)
    lines = [ln.strip() for ln in text_md.splitlines() if ln.strip()]
    return title, "\n".join(lines)[:40000], "bs4"


def needs_js_upgrade(status_code: int, html: str, extracted_md: str) -> bool:
    """Heuristic detecting JS-rendered SPA shells or anti-bot challenge pages."""
    if status_code in (403, 429, 503):
        return True
    low = (html or "")[:6000].lower()
    if any(m in low for m in CHALLENGE_MARKERS):
        return True
    if len(html or "") > 1500 and len(extracted_md.strip()) < 120:
        return True
    return False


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

    def _render_tier2(self, raw_url: str, screenshot: bool = False) -> dict[str, Any]:
        """Tier-2 lightweight browser adapter (Obscura HTTP/CDP bridge)."""
        if not self.cfg.tier2_cdp_url:
            return {"ok": False, "error": "tier2 lightweight browser endpoint not configured"}
        ok, reason = is_safe_public_url(raw_url)
        if not ok:
            return {"ok": False, "error": reason}
        endpoint = self.cfg.tier2_cdp_url.rstrip("/")
        try:
            with httpx.Client(timeout=self.cfg.request_timeout_sec) as client:
                r = client.post(
                    f"{endpoint}/render",
                    json={"url": raw_url, "screenshot": bool(screenshot)},
                )
                r.raise_for_status()
                data = r.json()
            html = str(data.get("html") or "")
            final_url = str(data.get("final_url") or raw_url)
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
            return {"ok": False, "error": f"L2 render failed: {exc}"}

    def _render_tier3(
        self, raw_url: str, proxy_url: str = "", screenshot: bool = False
    ) -> dict[str, Any]:
        """Tier-3 on-demand anti-bot headless browser (Patchright/Playwright) with concurrency guard."""
        if not self.cfg.tier3_enabled:
            return {"ok": False, "error": "tier3 heavy browser is disabled by config"}
        ok, reason = is_safe_public_url(raw_url)
        if not ok:
            return {"ok": False, "error": reason}
        if not self._tier3_sem.acquire(timeout=10.0):
            return {"ok": False, "error": "tier3 browser busy (concurrency limit reached)"}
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
            with sync_playwright() as p:
                browser = p.chromium.launch(**launch_kw)
                try:
                    page = browser.new_page(viewport={"width": 1280, "height": 800})
                    resp = page.goto(
                        raw_url,
                        wait_until="domcontentloaded",
                        timeout=int(self.cfg.tier3_timeout_sec * 1000),
                    )
                    page.wait_for_timeout(1200)
                    final_url = page.url
                    f_ok, f_reason = is_safe_public_url(final_url)
                    if not f_ok:
                        return {"ok": False, "error": f"redirect blocked: {f_reason}"}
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
            return {"ok": False, "error": f"L3 render failed: {exc}"}
        finally:
            self._tier3_sem.release()

    def fetch_cached(
        self, caller: CallerIdentity, url: str, max_chars: int = 12000, max_age_sec: int | None = None
    ) -> dict[str, Any]:
        """Zero-network shared cache read for multi-agent deduplication."""
        t0 = time.perf_counter()
        cap = max(500, min(int(max_chars or 12000), 40000))
        hit = self.storage.get_cached(url, max_age_sec=max_age_sec)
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
        t0 = time.perf_counter()

        if not bypass_cache and not is_private and not screenshot and tier_mode in ("auto", "l1"):
            hit = self.storage.get_cached(raw_url)
            if hit:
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

        plan, plan_err = self.router.resolve(raw_url, route, caller)
        if plan is None:
            return {"ok": False, "url": raw_url, "error": plan_err}

        # Direct Tier-2 / Tier-3 requests
        if tier_mode == "l2":
            res = self._render_tier2(raw_url, screenshot=screenshot)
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
        if tier_mode == "auto" and (err or needs_js_upgrade(status, body, clean_md)):
            if self.cfg.tier2_cdp_url:
                t2 = self._render_tier2(raw_url, screenshot=screenshot)
                if t2.get("ok"):
                    return self._finalize(caller, raw_url, t2, used_pool, cap, is_private, t0, "web_fetch")
            if self.cfg.tier3_enabled:
                t3 = self._render_tier3(raw_url, proxy_url=plan.primary_proxy, screenshot=screenshot)
                if t3.get("ok"):
                    return self._finalize(caller, raw_url, t3, used_pool, cap, is_private, t0, "web_fetch")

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
