"""SearXNG metasearch adapter with deduplication, fallback, and metering."""
from __future__ import annotations

import time
import urllib.parse
from typing import Any

import httpx

from truesight.config import TrueSightConfig
from truesight.security import CallerIdentity
from truesight.storage import TrueSightStorage, normalize_url

SEARXNG_HEADERS = {
    "X-Forwarded-For": "127.0.0.1",
    "X-Real-IP": "127.0.0.1",
    "Accept": "application/json",
}


def clean_search_url(raw_url: str) -> str:
    """Clean or drop malformed redirect URLs (e.g. Google's hostless `http:///url?opi=...`)."""
    s = str(raw_url or "").strip()
    if not s:
        return ""
    u = urllib.parse.urlsplit(s)
    if u.scheme not in ("http", "https"):
        return ""
    if not u.netloc:
        qs = urllib.parse.parse_qs(u.query)
        for key in ("q", "url", "u"):
            for cand in qs.get(key, []):
                if cand.startswith(("http://", "https://")):
                    cu = urllib.parse.urlsplit(cand)
                    if cu.netloc:
                        return cand
        return ""
    return s


class SearchEngine:
    def __init__(self, cfg: TrueSightConfig, storage: TrueSightStorage) -> None:
        self.cfg = cfg
        self.storage = storage

    def check_health(self) -> bool:
        try:
            with httpx.Client(timeout=3.0) as client:
                r = client.get(
                    self.cfg.searxng_url,
                    params={"q": "health", "format": "json"},
                    headers=SEARXNG_HEADERS,
                )
                return r.status_code == 200
        except Exception:
            return False

    def _query(
        self, query: str, categories: str, language: str, time_range: str, engines: str
    ) -> dict[str, Any]:
        params: dict[str, str] = {"q": query, "format": "json"}
        if engines:
            params["engines"] = engines
        elif categories:
            params["categories"] = categories
        if language and language != "auto":
            params["language"] = language
        if time_range in ("day", "week", "month", "year"):
            params["time_range"] = time_range
        with httpx.Client(timeout=self.cfg.search_timeout_sec) as client:
            r = client.get(self.cfg.searxng_url, params=params, headers=SEARXNG_HEADERS)
            r.raise_for_status()
            return r.json()

    @staticmethod
    def _collect_results(raw_items: list[dict[str, Any]], lim: int) -> tuple[list[dict[str, Any]], list[str]]:
        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        engines_used: list[str] = []
        for item in raw_items:
            url = clean_search_url(str(item.get("url") or ""))
            if not url:
                continue
            norm = normalize_url(url)
            if norm in seen:
                continue
            seen.add(norm)
            eng_name = str(item.get("engine") or "")
            if eng_name and eng_name not in engines_used:
                engines_used.append(eng_name)
            results.append(
                {
                    "title": str(item.get("title") or "").strip()[:200],
                    "url": url,
                    "snippet": str(item.get("content") or "").strip()[:400],
                    "engine": eng_name,
                }
            )
            if len(results) >= lim:
                break
        return results, engines_used

    def search(
        self,
        caller: CallerIdentity,
        query: str,
        categories: str = "general",
        limit: int = 8,
        language: str = "auto",
        time_range: str = "",
        engines: str = "",
    ) -> dict[str, Any]:
        q = str(query or "").strip()
        if not q:
            return {"ok": False, "error": "query is required"}
        lim = max(1, min(int(limit or 8), 20))
        cat = str(categories or "general").strip() or "general"
        lang = str(language or "auto").strip()
        tr = str(time_range or "").strip().lower()
        eng = str(engines or "").strip()

        t0 = time.perf_counter()
        try:
            data = self._query(q, cat, lang, tr, eng)
            results, engines_used = self._collect_results(data.get("results") or [], lim)
            fallback_used = ""
            if not results and not eng and cat != "general":
                data = self._query(q, "general", lang, tr, "")
                results, engines_used = self._collect_results(data.get("results") or [], lim)
                fallback_used = "general"
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            self.storage.record_usage(
                key_id=caller.key_id,
                tenant_type=caller.tenant_type,
                tool="web_search",
                layer="searxng",
                exit_pool="datacenter",
                cache_hit=False,
                ok=False,
                latency_ms=latency_ms,
                chars=0,
            )
            return {
                "ok": False,
                "query": q,
                "error_type": "upstream_search_error",
                "error": f"upstream search failed: {exc}",
                "latency_ms": latency_ms,
            }

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        self.storage.record_usage(
            key_id=caller.key_id,
            tenant_type=caller.tenant_type,
            tool="web_search",
            layer="searxng",
            exit_pool="datacenter",
            cache_hit=False,
            ok=True,
            latency_ms=latency_ms,
            chars=sum(len(r["snippet"]) for r in results),
        )
        out: dict[str, Any] = {
            "ok": True,
            "query": q,
            "count": len(results),
            "latency_ms": latency_ms,
            "engines_used": engines_used,
            "results": results,
        }
        if fallback_used:
            out["fallback"] = fallback_used
        return out
