"""Firecrawl-aligned bulk & discovery operations: site_map and batch_fetch."""
from __future__ import annotations

import concurrent.futures
import re
import time
import urllib.parse
from typing import Any

from bs4 import BeautifulSoup

from truesight.fetch_funnel import FetchFunnel
from truesight.security import CallerIdentity, is_safe_public_url
from truesight.storage import normalize_url

MAX_BATCH_URLS = 20
MAX_MAP_URLS = 200


def _extract_sitemap_locs(xml_text: str) -> list[str]:
    return [m.strip() for m in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", xml_text or "", re.I)]


def _extract_same_domain_links(html: str, base_url: str, base_host: str) -> list[str]:
    links: list[str] = []
    soup = BeautifulSoup(html or "", "html.parser")
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        full = urllib.parse.urljoin(base_url, href)
        u = urllib.parse.urlparse(full)
        if u.scheme in ("http", "https") and (u.hostname or "").lower() == base_host:
            links.append(full)
    return links


def run_site_map(
    funnel: FetchFunnel,
    caller: CallerIdentity,
    url: str,
    limit: int = 50,
    include_subdomains: bool = False,
    route: str = "auto",
) -> dict[str, Any]:
    """Discover public URLs on a target site via sitemap.xml and homepage link extraction."""
    raw_url = str(url or "").strip()
    ok, reason = is_safe_public_url(raw_url)
    if not ok:
        return {"ok": False, "url": raw_url, "error": reason}

    cap = max(1, min(int(limit or 50), MAX_MAP_URLS))
    u = urllib.parse.urlparse(raw_url)
    base_host = (u.hostname or "").lower()
    origin = f"{u.scheme}://{u.netloc}"
    t0 = time.perf_counter()

    plan, plan_err = funnel.router.resolve(raw_url, route, caller)
    if plan is None:
        return {"ok": False, "url": raw_url, "error": plan_err}

    discovered: list[str] = []
    seen: set[str] = set()
    sources: list[str] = []

    def _add(cand: str) -> None:
        if len(discovered) >= cap:
            return
        cu = urllib.parse.urlparse(cand)
        if cu.scheme not in ("http", "https") or not cu.hostname:
            return
        chost = cu.hostname.lower()
        if chost != base_host and not (include_subdomains and chost.endswith("." + base_host)):
            return
        norm = normalize_url(cand)
        if norm not in seen:
            seen.add(norm)
            discovered.append(norm)

    # 1. Probe /sitemap.xml
    sm_status, _, _, sm_body, sm_err = funnel._safe_http_get(f"{origin}/sitemap.xml", plan.primary_proxy)
    if not sm_err and sm_status == 200 and "<loc>" in sm_body.lower():
        sources.append("sitemap.xml")
        for loc in _extract_sitemap_locs(sm_body):
            _add(loc)

    # 2. Extract links from target page if still under cap
    if len(discovered) < cap:
        pg_status, final_url, _, pg_body, pg_err = funnel._safe_http_get(raw_url, plan.primary_proxy)
        if not pg_err and pg_status < 400:
            sources.append("html_links")
            _add(final_url)
            for link in _extract_same_domain_links(pg_body, final_url, base_host):
                _add(link)

    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    funnel.storage.record_usage(
        key_id=caller.key_id,
        tenant_type=caller.tenant_type,
        tool="site_map",
        layer="L1",
        exit_pool=plan.primary_pool,
        cache_hit=False,
        ok=True,
        latency_ms=latency_ms,
        chars=len(discovered),
    )
    return {
        "ok": True,
        "url": raw_url,
        "host": base_host,
        "count": len(discovered),
        "sources": sources,
        "latency_ms": latency_ms,
        "urls": discovered,
    }


def run_batch_fetch(
    funnel: FetchFunnel,
    caller: CallerIdentity,
    urls: list[str],
    max_chars: int = 8000,
    route: str = "auto",
    tier: str = "auto",
    concurrency: int = 4,
    is_private: bool = False,
) -> dict[str, Any]:
    """Concurrently fetch multiple URLs through the 3-tier funnel with deduplication."""
    if not isinstance(urls, list) or not urls:
        return {"ok": False, "error": "urls must be a non-empty list"}
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        s = str(raw or "").strip()
        if not s:
            continue
        norm = normalize_url(s)
        if norm not in seen:
            seen.add(norm)
            cleaned.append(s)
        if len(cleaned) >= MAX_BATCH_URLS:
            break
    if not cleaned:
        return {"ok": False, "error": "no valid URLs provided"}

    workers = max(1, min(int(concurrency or 4), 8, len(cleaned)))
    t0 = time.perf_counter()

    def _one(u: str) -> dict[str, Any]:
        return funnel.fetch(
            caller,
            u,
            max_chars=max_chars,
            bypass_cache=False,
            route=route,
            tier=tier,
            is_private=is_private,
        )

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_one, cleaned))

    ok_count = sum(1 for r in results if r.get("ok"))
    return {
        "ok": True,
        "total": len(results),
        "succeeded": ok_count,
        "failed": len(results) - ok_count,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
        "results": results,
    }
