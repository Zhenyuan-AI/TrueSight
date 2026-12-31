"""Vertical ecosystem channels & platform-scoped search (GEO + content creator verticals)."""
from __future__ import annotations

import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from truesight.search_engine import SearchEngine
from truesight.security import CallerIdentity
from truesight.storage import normalize_url

# Known low-signal SEO content farms filtered out of vertical searches
NOISE_DOMAINS: frozenset[str] = frozenset(
    {
        "pinterest.com",
        "quora.com",
        "360doc.com",
        "docin.com",
        "book118.com",
        "mbalib.com",
    }
)

PLATFORM_DOMAINS: dict[str, tuple[str, ...]] = {
    "bilibili": ("bilibili.com",),
    "xiaohongshu": ("xiaohongshu.com",),
    "douyin": ("douyin.com", "iesdouyin.com"),
    "wechat": ("mp.weixin.qq.com",),
    "zhihu": ("zhihu.com",),
    "youtube": ("youtube.com", "youtu.be"),
    "reddit": ("reddit.com",),
    "github": ("github.com",),
    "hackernews": ("news.ycombinator.com",),
    "arxiv": ("arxiv.org",),
    "huggingface": ("huggingface.co",),
    "amazon": ("amazon.com",),
    "jd": ("jd.com",),
    "taobao": ("taobao.com", "tmall.com"),
    "1688": ("1688.com",),
    "wikipedia": ("wikipedia.org",),
}


@dataclass(frozen=True)
class VerticalChannel:
    id: str
    name: str
    description: str
    platforms: tuple[str, ...]
    default_categories: str = "general"
    default_language: str = "auto"


VERTICAL_CHANNELS: dict[str, VerticalChannel] = {
    "media_viral": VerticalChannel(
        id="media_viral",
        name="自媒体爆款垂类",
        description="穿透 B站 / 小红书 / 抖音 / 微信公众号 / 知乎 / YouTube，聚合高价值内容与原始链接",
        platforms=("bilibili", "xiaohongshu", "douyin", "wechat", "zhihu", "youtube"),
        default_categories="general",
    ),
    "geo_monitor": VerticalChannel(
        id="geo_monitor",
        name="GEO 品牌声量监测",
        description="跨国内外权威信源（公众号 / 知乎 / Reddit / GitHub / Wikipedia / 新闻）监测品牌引用与口碑",
        platforms=("wechat", "zhihu", "reddit", "github", "wikipedia"),
        default_categories="general",
    ),
    "ecommerce_select": VerticalChannel(
        id="ecommerce_select",
        name="电商选品与口碑垂类",
        description="聚合小红书 / 知乎 / B站 / 京东 / 1688 / Amazon / Reddit 真实测评与商品情报",
        platforms=("xiaohongshu", "zhihu", "bilibili", "jd", "1688", "amazon", "reddit"),
        default_categories="general",
    ),
    "ai_intel": VerticalChannel(
        id="ai_intel",
        name="AI 与硬核科技情报",
        description="直达 GitHub / HackerNews / arXiv / HuggingFace / YouTube 一手项目与论文",
        platforms=("github", "hackernews", "arxiv", "huggingface", "youtube"),
        default_categories="it",
    ),
}


def list_verticals() -> list[dict[str, Any]]:
    return [
        {
            "id": ch.id,
            "name": ch.name,
            "description": ch.description,
            "platforms": list(ch.platforms),
            "default_categories": ch.default_categories,
        }
        for ch in VERTICAL_CHANNELS.values()
    ]


def detect_platform(url: str) -> str:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    for plat, domains in PLATFORM_DOMAINS.items():
        if any(host == d or host.endswith("." + d) for d in domains):
            return plat
    return "web"


def _is_noise_domain(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in NOISE_DOMAINS)


def _build_site_clause(platforms: list[str]) -> str:
    domains: list[str] = []
    for p in platforms:
        for d in PLATFORM_DOMAINS.get(p, ()):
            if d not in domains:
                domains.append(d)
    if not domains:
        return ""
    return "(" + " OR ".join(f"site:{d}" for d in domains[:6]) + ")"


def run_vertical_search(
    search: SearchEngine,
    caller: CallerIdentity,
    query: str,
    vertical: str = "media_viral",
    platforms: list[str] | None = None,
    limit: int = 12,
    time_range: str = "",
    language: str = "auto",
) -> dict[str, Any]:
    """Run vertical-scoped, noise-filtered search across selected ecosystem platforms."""
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "error": "query is required"}

    vid = str(vertical or "media_viral").strip().lower()
    if vid != "all" and vid not in VERTICAL_CHANNELS:
        return {
            "ok": False,
            "error": f"unknown vertical: {vid} (available: {', '.join(VERTICAL_CHANNELS.keys())}, all)",
        }

    lim = max(1, min(int(limit or 12), 20))
    ch = VERTICAL_CHANNELS.get(vid)
    selected_platforms: list[str] = []
    if platforms:
        for p in platforms:
            key = str(p or "").strip().lower()
            if key in PLATFORM_DOMAINS and key not in selected_platforms:
                selected_platforms.append(key)
        if not selected_platforms:
            return {
                "ok": False,
                "error": f"no valid platforms specified (available: {', '.join(sorted(PLATFORM_DOMAINS.keys()))})",
            }
    elif ch is not None:
        selected_platforms = list(ch.platforms)

    t0 = time.perf_counter()
    cat = ch.default_categories if ch else "general"
    lang = str(language or (ch.default_language if ch else "auto")).strip() or "auto"

    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    engines_used: list[str] = []
    fallback_broad = False

    def _absorb(res: dict[str, Any]) -> None:
        for e in res.get("engines_used") or []:
            if e and e not in engines_used:
                engines_used.append(e)
        for item in res.get("results") or []:
            url = str(item.get("url") or "").strip()
            if not url or _is_noise_domain(url):
                continue
            norm = normalize_url(url)
            if norm in seen:
                continue
            seen.add(norm)
            plat = detect_platform(url)
            merged.append(
                {
                    "title": str(item.get("title") or ""),
                    "url": url,
                    "snippet": str(item.get("snippet") or ""),
                    "platform": plat,
                    "vertical": vid,
                    "engine": str(item.get("engine") or ""),
                }
            )

    if selected_platforms:
        site_clause = _build_site_clause(selected_platforms)
        scoped_q = f"{q} {site_clause}".strip()
        r_scoped = search.search(
            caller, scoped_q, categories=cat, limit=lim, language=lang, time_range=time_range
        )
        if not r_scoped.get("ok"):
            return r_scoped
        _absorb(r_scoped)

    # Backfill with clean general query if scoped search returned fewer than half requested
    if len(merged) < max(3, lim // 2):
        fallback_broad = True
        r_broad = search.search(
            caller, q, categories=cat, limit=lim, language=lang, time_range=time_range
        )
        if r_broad.get("ok"):
            _absorb(r_broad)

    # Prioritize exact platform matches first
    if selected_platforms:
        plat_set = set(selected_platforms)
        merged.sort(key=lambda x: (0 if x["platform"] in plat_set else 1))

    final_items = merged[:lim]
    platform_counts: dict[str, int] = {}
    for it in final_items:
        p = it["platform"]
        platform_counts[p] = platform_counts.get(p, 0) + 1

    out: dict[str, Any] = {
        "ok": True,
        "query": q,
        "vertical": vid,
        "vertical_name": ch.name if ch else "全网垂类聚合",
        "platforms_targeted": selected_platforms,
        "platform_counts": platform_counts,
        "count": len(final_items),
        "engines_used": engines_used,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
        "results": final_items,
    }
    if fallback_broad:
        out["broad_backfill"] = True
    return out
