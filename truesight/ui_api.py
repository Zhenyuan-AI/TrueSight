"""Web Console REST API helpers for TrueSight."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from truesight import __version__
from truesight.extract_ops import run_extract_structured
from truesight.fetch_funnel import FetchFunnel
from truesight.firecrawl_ops import run_batch_fetch, run_site_map
from truesight.routing import ExitPoolRouter
from truesight.search_engine import SearchEngine
from truesight.security import CallerIdentity
from truesight.storage import TrueSightStorage
from truesight.verticals import list_verticals, run_vertical_search


def get_tailscale_status() -> tuple[str, str | None, list[dict[str, Any]]]:
    state = "not_installed"
    exit_node_id: str | None = None
    peers: list[dict[str, Any]] = []
    try:
        r = subprocess.run(
            ["tailscale", "status", "--json"], capture_output=True, text=True, timeout=4
        )
        if r.returncode != 0:
            return "unavailable", None, peers
        st = json.loads(r.stdout)
        state = str(st.get("BackendState") or "unknown")
        en = st.get("ExitNodeStatus") or {}
        if isinstance(en, dict) and en.get("ID"):
            exit_node_id = str(en["ID"])
        self_node = st.get("Self") or {}
        if self_node:
            ips = self_node.get("TailscaleIPs") or []
            peers.append(
                {
                    "name": str(self_node.get("HostName") or "self"),
                    "ip": str(ips[0]) if ips else "",
                    "os": str(self_node.get("OS") or ""),
                    "online": bool(self_node.get("Online", True)),
                    "exit_node": bool(self_node.get("ExitNode", False)),
                    "exit_node_option": bool(self_node.get("ExitNodeOption", False)),
                    "is_self": True,
                }
            )
        for p in (st.get("Peer") or {}).values():
            ips = p.get("TailscaleIPs") or []
            peers.append(
                {
                    "name": str(p.get("HostName") or ""),
                    "ip": str(ips[0]) if ips else "",
                    "os": str(p.get("OS") or ""),
                    "online": bool(p.get("Online", False)),
                    "exit_node": bool(p.get("ExitNode", False)),
                    "exit_node_option": bool(p.get("ExitNodeOption", False)),
                    "is_self": False,
                }
            )
    except Exception:
        pass
    return state, exit_node_id, peers


def build_health_payload(search: SearchEngine) -> dict[str, Any]:
    """Minimal unauthenticated liveness payload (zero tenant/key_id/internal-pool leakage)."""
    return {
        "ok": True,
        "service": "truesight-mcp",
        "version": __version__,
        "searxng_ok": search.check_health(),
    }


def build_status_payload(
    search: SearchEngine,
    funnel: FetchFunnel,
    router: ExitPoolRouter,
    storage: TrueSightStorage,
    caller: CallerIdentity | None = None,
    include_details: bool = False,
) -> dict[str, Any]:
    is_internal = caller is not None and caller.tenant_type == "internal"
    is_internal_admin = is_internal and caller.role == "admin"
    pools = router.pool_health()
    visible_pools = pools if is_internal else {k: v for k, v in pools.items() if k != "internal_mobile"}
    scope_key = None if is_internal_admin else (caller.key_id if caller is not None else "__none__")

    payload: dict[str, Any] = {
        "ok": True,
        "service": "truesight-mcp",
        "version": __version__,
        "searxng_ok": search.check_health(),
        "tiers": funnel.tier_capabilities(),
        "exit_pools": visible_pools,
        "cached_urls": storage.cache_count(tenant_type="internal" if is_internal else "commercial"),
        "stats": storage.usage_summary(86400, key_id=scope_key),
    }
    if is_internal:
        ts_state, ts_exit, peers = get_tailscale_status()
        payload["tailscale_state"] = ts_state
        payload["tailscale_exit_node"] = ts_exit
        payload["exit_node_proxy_ready"] = bool(pools["internal_mobile"]["ready"])
        if include_details:
            payload["peers"] = peers
    if include_details:
        # Commercial callers must not see shared recent_cache URLs from other tenants
        payload["recent_cache"] = storage.list_recent_cache(25, tenant_type="internal") if is_internal else []
    return payload


def handle_console_get(
    path: str,
    web_dir: Path,
    caller: CallerIdentity | None,
    search: SearchEngine,
    funnel: FetchFunnel,
    router: ExitPoolRouter,
    storage: TrueSightStorage,
) -> tuple[int, str, bytes] | None:
    clean = path.split("?", 1)[0].rstrip("/") or "/"
    if clean == "/":
        index = web_dir / "index.html"
        if not index.is_file():
            return 404, "text/plain; charset=utf-8", b"index.html not found"
        return 200, "text/html; charset=utf-8", index.read_bytes()
    if clean == "/app":
        app_page = web_dir / "app.html"
        if not app_page.is_file():
            return 404, "text/plain; charset=utf-8", b"app.html not found"
        return 200, "text/html; charset=utf-8", app_page.read_bytes()
    if clean == "/manifest.webmanifest":
        for fname in ("manifest.json", "manifest.webmanifest"):
            mf = web_dir / fname
            if mf.is_file():
                return 200, "application/manifest+json; charset=utf-8", mf.read_bytes()
        fallback = json.dumps(
            {
                "name": "TrueSight · 真瞳之眼",
                "short_name": "真瞳之眼",
                "start_url": "/app",
                "display": "standalone",
                "background_color": "#C8401F",
                "theme_color": "#C8401F",
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return 200, "application/manifest+json; charset=utf-8", fallback
    if clean == "/api/verticals":
        if caller is None:
            return 401, "application/json; charset=utf-8", b'{"ok":false,"error":"unauthorized"}'
        return 200, "application/json; charset=utf-8", json.dumps(
            {"ok": True, "verticals": list_verticals()}, ensure_ascii=False
        ).encode("utf-8")
    if clean == "/api/status":
        if caller is None:
            return 401, "application/json; charset=utf-8", b'{"ok":false,"error":"unauthorized"}'
        st = build_status_payload(
            search, funnel, router, storage, caller=caller, include_details=True
        )
        st["caller"] = {"key_id": caller.key_id, "tenant_type": caller.tenant_type, "role": caller.role}
        return 200, "application/json; charset=utf-8", json.dumps(st, ensure_ascii=False).encode("utf-8")
    return None


def handle_console_post(
    path: str,
    body: dict[str, Any],
    caller: CallerIdentity,
    search: SearchEngine,
    funnel: FetchFunnel,
    storage: TrueSightStorage,
) -> tuple[int, dict[str, Any]] | None:
    clean = path.split("?", 1)[0].rstrip("/")
    if clean == "/api/search":
        return 200, search.search(
            caller,
            body.get("query", ""),
            body.get("categories", "general"),
            body.get("limit", 8),
            body.get("language", "auto"),
            body.get("time_range", ""),
            body.get("engines", ""),
        )
    if clean == "/api/fetch":
        return 200, funnel.fetch(
            caller,
            body.get("url", ""),
            max_chars=body.get("max_chars", 16000),
            bypass_cache=bool(body.get("bypass_cache", False)),
            route=body.get("route", "auto"),
            tier=body.get("tier", "auto"),
            is_private=bool(body.get("private", False)),
            screenshot=bool(body.get("screenshot", False)),
        )
    if clean == "/api/map":
        return 200, run_site_map(
            funnel,
            caller,
            body.get("url", ""),
            limit=body.get("limit", 50),
            include_subdomains=bool(body.get("include_subdomains", False)),
            route=body.get("route", "auto"),
        )
    if clean == "/api/batch_fetch":
        return 200, run_batch_fetch(
            funnel,
            caller,
            body.get("urls") or [],
            max_chars=body.get("max_chars", 8000),
            route=body.get("route", "auto"),
            tier=body.get("tier", "auto"),
            concurrency=body.get("concurrency", 4),
            is_private=bool(body.get("private", False)),
        )
    if clean == "/api/vertical_search":
        return 200, run_vertical_search(
            search,
            caller,
            body.get("query", ""),
            vertical=body.get("vertical", "media_viral"),
            platforms=body.get("platforms"),
            limit=body.get("limit", 12),
            time_range=body.get("time_range", ""),
            language=body.get("language", "auto"),
        )
    if clean == "/api/extract":
        return 200, run_extract_structured(
            funnel,
            caller,
            body.get("url", ""),
            schema=body.get("schema"),
            route=body.get("route", "auto"),
            include_markdown=bool(body.get("include_markdown", False)),
            max_chars=body.get("max_chars", 8000),
        )
    if clean == "/api/cache/clear":
        if not (caller.tenant_type == "internal" and caller.role == "admin"):
            return 403, {"ok": False, "error": "internal admin role required"}
        return 200, {"ok": True, "removed": storage.clear_cache()}
    return None
