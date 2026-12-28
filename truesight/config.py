"""Centralized environment-driven configuration for TrueSight (zero hardcoding)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return tuple(x.strip().lower() for x in raw.split(",") if x.strip())


DEFAULT_RESIDENTIAL_DOMAINS: tuple[str, ...] = (
    "mp.weixin.qq.com",
    "xiaohongshu.com",
    "zhihu.com",
    "weibo.com",
    "bilibili.com",
    "douyin.com",
    "toutiao.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "dianping.com",
    "1688.com",
    "xueqiu.com",
)


@dataclass(frozen=True)
class TrueSightConfig:
    host: str = "127.0.0.1"
    port: int = 8890
    data_dir: Path = Path("./data")
    token_file: Path = Path("./.mcp_token")
    api_keys_file: Path = Path("./data/api_keys.json")
    searxng_url: str = "http://127.0.0.1:8888/search"
    cache_ttl_sec: int = 3600
    max_redirects: int = 5
    request_timeout_sec: float = 18.0
    search_timeout_sec: float = 12.0
    # Exit pool proxies
    internal_mobile_proxy: str = ""
    commercial_res_proxy: str = ""
    residential_domains: tuple[str, ...] = field(default_factory=lambda: DEFAULT_RESIDENTIAL_DOMAINS)
    # Tier-2 lightweight headless browser (e.g. Obscura CDP endpoint or HTTP API)
    tier2_cdp_url: str = ""
    tier2_engine_name: str = "obscura"
    # Tier-3 heavy anti-bot fallback (Patchright / Camoufox on-demand single instance)
    tier3_enabled: bool = False
    tier3_max_concurrency: int = 1
    tier3_timeout_sec: float = 25.0

    @property
    def cache_db(self) -> Path:
        return self.data_dir / "truesight.db"

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "TrueSightConfig":
        root = base_dir or Path(os.environ.get("TRUESIGHT_HOME", ".")).resolve()
        data_dir = Path(os.environ.get("TRUESIGHT_DATA_DIR", str(root / "data")))
        token_file = Path(os.environ.get("TRUESIGHT_TOKEN_FILE", str(root / ".mcp_token")))
        keys_file = Path(os.environ.get("TRUESIGHT_API_KEYS_FILE", str(data_dir / "api_keys.json")))
        return cls(
            host=os.environ.get("TRUESIGHT_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_env_int("TRUESIGHT_PORT", _env_int("SEARCH_MCP_PORT", 8890)),
            data_dir=data_dir,
            token_file=token_file,
            api_keys_file=keys_file,
            searxng_url=os.environ.get("SEARXNG_URL", "http://127.0.0.1:8888/search").strip(),
            cache_ttl_sec=_env_int("CACHE_TTL_SEC", 3600),
            max_redirects=_env_int("TRUESIGHT_MAX_REDIRECTS", 5),
            request_timeout_sec=_env_float("TRUESIGHT_FETCH_TIMEOUT", 18.0),
            search_timeout_sec=_env_float("TRUESIGHT_SEARCH_TIMEOUT", 12.0),
            internal_mobile_proxy=os.environ.get(
                "TRUESIGHT_INTERNAL_MOBILE_PROXY",
                os.environ.get("EXIT_NODE_PROXY", ""),
            ).strip(),
            commercial_res_proxy=os.environ.get("TRUESIGHT_COMMERCIAL_RES_PROXY", "").strip(),
            residential_domains=_env_list("TRUESIGHT_RESIDENTIAL_DOMAINS", DEFAULT_RESIDENTIAL_DOMAINS),
            tier2_cdp_url=os.environ.get("TRUESIGHT_TIER2_CDP_URL", "").strip(),
            tier2_engine_name=os.environ.get("TRUESIGHT_TIER2_ENGINE", "obscura").strip() or "obscura",
            tier3_enabled=os.environ.get("TRUESIGHT_TIER3_ENABLED", "").strip().lower() in ("1", "true", "yes"),
            tier3_max_concurrency=max(1, _env_int("TRUESIGHT_TIER3_MAX_CONCURRENCY", 1)),
            tier3_timeout_sec=_env_float("TRUESIGHT_TIER3_TIMEOUT", 25.0),
        )
