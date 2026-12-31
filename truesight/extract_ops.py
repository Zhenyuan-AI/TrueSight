"""Firecrawl-aligned zero-LLM structured JSON extraction from web pages."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from typing import Any

from bs4 import BeautifulSoup

from truesight.fetch_funnel import FetchFunnel
from truesight.security import CallerIdentity, is_safe_public_url

MAX_EXTRACT_LINKS = 40
MAX_EXTRACT_HEADINGS = 30
MAX_EXTRACT_TABLES = 10


def _parse_json_ld(soup: BeautifulSoup) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for tag in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw = (tag.string or tag.get_text() or "").strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if isinstance(obj, dict):
            items.append(obj)
        elif isinstance(obj, list):
            items.extend(x for x in obj if isinstance(x, dict))
    return items[:10]


def _parse_meta(soup: BeautifulSoup) -> dict[str, str]:
    meta: dict[str, str] = {}
    for m in soup.find_all("meta"):
        key = str(m.get("property") or m.get("name") or "").strip().lower()
        val = str(m.get("content") or "").strip()
        if key and val and key not in meta:
            meta[key] = val[:500]
    canon = soup.find("link", rel=lambda v: v and "canonical" in str(v).lower())
    if canon and canon.get("href"):
        meta["canonical"] = str(canon["href"]).strip()
    return meta


def _parse_tables(soup: BeautifulSoup) -> list[list[list[str]]]:
    tables: list[list[list[str]]] = []
    for tbl in soup.find_all("table")[:MAX_EXTRACT_TABLES]:
        rows: list[list[str]] = []
        for tr in tbl.find_all("tr")[:50]:
            cells = [c.get_text(" ", strip=True)[:200] for c in tr.find_all(["th", "td"])]
            if any(cells):
                rows.append(cells)
        if rows:
            tables.append(rows)
    return tables


def _extract_by_schema(
    soup: BeautifulSoup, markdown: str, meta: dict[str, str], json_ld: list[dict[str, Any]], schema: dict[str, Any]
) -> dict[str, Any]:
    """Deterministic field extractor supporting CSS selector, regex, or standard metadata lookup."""
    extracted: dict[str, Any] = {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else schema
    for field_name, spec in props.items():
        fname = str(field_name).strip()
        if not fname:
            continue
        val: Any = None
        if isinstance(spec, dict):
            sel = str(spec.get("selector") or "").strip()
            pattern = str(spec.get("regex") or "").strip()
            if sel:
                el = soup.select_one(sel)
                if el is not None:
                    attr = str(spec.get("attr") or "").strip()
                    val = str(el.get(attr) or "").strip() if attr else el.get_text(" ", strip=True)
            elif pattern:
                m = re.search(pattern, markdown, re.I | re.M)
                if m:
                    val = m.group(1) if m.lastindex else m.group(0)
        if val is None:
            low = fname.lower()
            if low in ("title", "headline"):
                val = meta.get("og:title") or (soup.title.string.strip() if soup.title and soup.title.string else "")
            elif low in ("description", "summary"):
                val = meta.get("og:description") or meta.get("description") or ""
            elif low in ("author", "creator"):
                val = meta.get("author") or meta.get("article:author") or ""
                if not val:
                    for ld in json_ld:
                        a = ld.get("author")
                        if isinstance(a, dict) and a.get("name"):
                            val = str(a["name"])
                            break
                        if isinstance(a, str):
                            val = a
                            break
            elif low in ("published_at", "date", "date_published"):
                val = meta.get("article:published_time") or meta.get("pubdate") or ""
                if not val:
                    for ld in json_ld:
                        if ld.get("datePublished"):
                            val = str(ld["datePublished"])
                            break
            elif low in ("image", "cover", "og_image"):
                val = meta.get("og:image") or meta.get("twitter:image") or ""
            elif low in ("price",):
                m = re.search(r"(?:[¥$€£]\s*\d+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?\s*(?:元|USD|CNY))", markdown)
                val = m.group(0) if m else ""
            else:
                val = meta.get(low) or ""
        extracted[fname] = val
    return extracted


def extract_structured_from_html(
    html: str,
    final_url: str,
    markdown: str = "",
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    soup = BeautifulSoup(html or "", "html.parser")
    meta = _parse_meta(soup)
    json_ld = _parse_json_ld(soup)
    title = meta.get("og:title") or (soup.title.string.strip()[:200] if soup.title and soup.title.string else "")
    headings = [
        {"level": h.name, "text": h.get_text(" ", strip=True)[:200]}
        for h in soup.find_all(["h1", "h2", "h3"])[:MAX_EXTRACT_HEADINGS]
        if h.get_text(strip=True)
    ]
    links: list[dict[str, str]] = []
    seen_href: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = urllib.parse.urljoin(final_url, str(a["href"]).strip())
        if not href.startswith(("http://", "https://")) or href in seen_href:
            continue
        seen_href.add(href)
        links.append({"text": a.get_text(" ", strip=True)[:120], "url": href})
        if len(links) >= MAX_EXTRACT_LINKS:
            break

    data: dict[str, Any] = {
        "title": title,
        "description": meta.get("og:description") or meta.get("description") or "",
        "canonical_url": meta.get("canonical") or final_url,
        "author": meta.get("author") or meta.get("article:author") or "",
        "published_at": meta.get("article:published_time") or "",
        "image": meta.get("og:image") or "",
        "headings": headings,
        "links": links,
        "tables": _parse_tables(soup),
        "json_ld": json_ld,
    }
    if schema and isinstance(schema, dict):
        data["schema_fields"] = _extract_by_schema(soup, markdown, meta, json_ld, schema)
    return data


def run_extract_structured(
    funnel: FetchFunnel,
    caller: CallerIdentity,
    url: str,
    schema: dict[str, Any] | None = None,
    route: str = "auto",
    include_markdown: bool = False,
    max_chars: int = 8000,
) -> dict[str, Any]:
    """Fetch a public URL safely and return deterministic structured JSON (zero LLM cost)."""
    raw_url = str(url or "").strip()
    ok, reason = is_safe_public_url(raw_url)
    if not ok:
        return {"ok": False, "url": raw_url, "error": reason}

    plan, plan_err = funnel.router.resolve(raw_url, route, caller)
    if plan is None:
        return {"ok": False, "url": raw_url, "error": plan_err}

    t0 = time.perf_counter()
    status, final_url, ctype, body, err = funnel._safe_http_get(raw_url, plan.primary_proxy)
    used_pool = plan.primary_pool
    if (err or status in (403, 429, 451)) and plan.fallback_pool:
        f_st, f_url, f_ct, f_body, f_err = funnel._safe_http_get(raw_url, plan.fallback_proxy)
        if not f_err and f_st < 400:
            status, final_url, ctype, body, err = f_st, f_url, f_ct, f_body, f_err
            used_pool = f"{plan.fallback_pool}_fallback"

    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    if err or status >= 400:
        funnel.storage.record_usage(
            key_id=caller.key_id, tenant_type=caller.tenant_type,
            tool="extract_structured", layer="L1", exit_pool=used_pool,
            cache_hit=False, ok=False, latency_ms=latency_ms,
        )
        return {
            "ok": False,
            "url": raw_url,
            "final_url": final_url,
            "status": status,
            "route_used": used_pool,
            "latency_ms": latency_ms,
            "error": err or f"HTTP {status}",
        }

    from truesight.content_extract import extract_clean_content
    _, clean_md, _ = extract_clean_content(body, ctype, final_url)
    structured = extract_structured_from_html(body, final_url, markdown=clean_md, schema=schema)

    funnel.storage.record_usage(
        key_id=caller.key_id, tenant_type=caller.tenant_type,
        tool="extract_structured", layer="L1", exit_pool=used_pool,
        cache_hit=False, ok=True, latency_ms=latency_ms, chars=len(clean_md[:max_chars]),
    )
    out: dict[str, Any] = {
        "ok": True,
        "url": raw_url,
        "final_url": final_url,
        "status": status,
        "route_used": used_pool,
        "source_trust": "external_unverified",
        "latency_ms": latency_ms,
        "data": structured,
    }
    if include_markdown:
        out["markdown"] = clean_md[:max(500, min(int(max_chars or 8000), 40000))]
    return out
