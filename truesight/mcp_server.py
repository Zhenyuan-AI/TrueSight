#!/usr/bin/env python3
"""TrueSight Streamable HTTP JSON-RPC 2.0 MCP Gateway + Web Console."""
from __future__ import annotations

import json
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from truesight import __version__
from truesight.auth_users import UserAuthStore
from truesight.config import TrueSightConfig
from truesight.extract_ops import run_extract_structured
from truesight.fetch_funnel import FetchFunnel
from truesight.firecrawl_ops import run_batch_fetch, run_site_map
from truesight.routing import ExitPoolRouter
from truesight.search_engine import SearchEngine
from truesight.security import authenticate_bearer
from truesight.storage import TrueSightStorage
from truesight.ui_api import (
    build_health_payload,
    build_status_payload,
    handle_console_get,
    handle_console_post,
)
from truesight.verticals import list_verticals, run_vertical_search

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "web_search",
        "description": "Search the live web via private SearXNG metasearch engine with deduplication and fallback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query keywords"},
                "categories": {"type": "string", "description": "general, news, it, science (default general)"},
                "limit": {"type": "integer", "description": "Max results (1-20, default 8)"},
                "language": {"type": "string", "description": "Optional language code e.g. zh-CN, en, all (default auto)"},
                "time_range": {"type": "string", "description": "Optional time filter: day, week, month, year"},
                "engines": {"type": "string", "description": "Optional comma-separated engines e.g. google,bing,github"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "web_fetch",
        "description": "Fetch a public URL through the 3-tier cost-aware funnel (L1 static -> L2 light browser -> L3 anti-bot) with SSRF guard and clean Markdown extraction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http/https URL to fetch"},
                "max_chars": {"type": "integer", "description": "Max Markdown chars (500-40000, default 12000)"},
                "bypass_cache": {"type": "boolean", "description": "Force fresh fetch (default false)"},
                "route": {"type": "string", "description": "auto, datacenter/direct, internal_mobile/exit_node, or commercial_res"},
                "tier": {"type": "string", "description": "auto, l1, l2, or l3 (default auto)"},
                "private": {"type": "boolean", "description": "If true, never store result in shared cache"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "fetch_cached",
        "description": "Zero-network read from the shared deduplication cache (by normalized URL).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public URL to look up in shared cache"},
                "max_chars": {"type": "integer", "description": "Max Markdown chars (500-40000, default 12000)"},
                "max_age_sec": {"type": "integer", "description": "Optional max cache age in seconds"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "browser_render",
        "description": "Render a JS-heavy page via Tier-2 (Obscura) or Tier-3 (Patchright) headless browser with optional screenshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http/https URL to render"},
                "tier": {"type": "string", "description": "l2 (lightweight) or l3 (heavy anti-bot), default l2"},
                "route": {"type": "string", "description": "auto, direct, exit_node, or commercial_res"},
                "screenshot": {"type": "boolean", "description": "Return base64 PNG screenshot if supported"},
                "max_chars": {"type": "integer", "description": "Max Markdown chars (500-40000, default 12000)"},
                "private": {"type": "boolean", "description": "If true, never store result in shared cache"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "batch_fetch",
        "description": "Concurrently fetch up to 20 public URLs through the 3-tier funnel with deduplication and shared cache.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {"type": "array", "items": {"type": "string"}, "description": "List of public http/https URLs (max 20)"},
                "max_chars": {"type": "integer", "description": "Max Markdown chars per URL (default 8000)"},
                "route": {"type": "string", "description": "auto, datacenter/direct, internal_mobile/exit_node, or commercial_res"},
                "tier": {"type": "string", "description": "auto, l1, l2, or l3 (default auto)"},
                "concurrency": {"type": "integer", "description": "Worker threads (1-8, default 4)"},
                "private": {"type": "boolean", "description": "If true, never store results in shared cache"},
            },
            "required": ["urls"],
        },
    },
    {
        "name": "site_map",
        "description": "Discover public URLs on a website via sitemap.xml and homepage link extraction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target site URL (e.g. https://docs.example.com)"},
                "limit": {"type": "integer", "description": "Max URLs to return (1-200, default 50)"},
                "include_subdomains": {"type": "boolean", "description": "Include subdomains (default false)"},
                "route": {"type": "string", "description": "auto, datacenter/direct, internal_mobile/exit_node, or commercial_res"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "vertical_search",
        "description": "Search across curated vertical ecosystem channels (media_viral, geo_monitor, ecommerce_select, ai_intel) with platform tagging and noise-farm filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query keywords"},
                "vertical": {"type": "string", "description": "media_viral, geo_monitor, ecommerce_select, ai_intel, or all"},
                "platforms": {"type": "array", "items": {"type": "string"}, "description": "Optional platform filter e.g. ['bilibili','zhihu','youtube']"},
                "limit": {"type": "integer", "description": "Max results (1-20, default 12)"},
                "time_range": {"type": "string", "description": "Optional time filter: day, week, month, year"},
                "language": {"type": "string", "description": "Optional language code (default auto)"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_verticals",
        "description": "List available vertical ecosystem channels and their target platforms.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "extract_structured",
        "description": "Zero-LLM structured JSON extraction from a public URL (OpenGraph, JSON-LD, headings, links, tables, plus optional custom field schema).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http/https URL to extract"},
                "schema": {"type": "object", "description": "Optional field schema mapping field names to {selector, attr, regex} or standard metadata names"},
                "route": {"type": "string", "description": "auto, datacenter/direct, internal_mobile/exit_node, or commercial_res"},
                "include_markdown": {"type": "boolean", "description": "Also include cleaned Markdown body (default false)"},
                "max_chars": {"type": "integer", "description": "Max Markdown chars if included (default 8000)"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "search_mcp_status",
        "description": "Return TrueSight health, 3-tier engine readiness, exit pool status, and 24h usage stats.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class TrueSightApp:
    """Dependency container holding TrueSight runtime services."""

    def __init__(self, cfg: TrueSightConfig, web_dir: Path | None = None) -> None:
        self.cfg = cfg
        self.web_dir = web_dir or (Path(__file__).resolve().parent / "web")
        self.storage = TrueSightStorage(cfg.cache_db, cache_ttl_sec=cfg.cache_ttl_sec)
        self.user_auth = UserAuthStore(cfg.cache_db)
        self.router = ExitPoolRouter(cfg)
        self.search = SearchEngine(cfg, self.storage)
        self.funnel = FetchFunnel(cfg, self.router, self.storage)

    def dispatch_tool(self, tname: str, args: dict[str, Any], caller: Any) -> dict[str, Any] | None:
        if tname == "web_search":
            return self.search.search(
                caller,
                args.get("query", ""),
                args.get("categories", "general"),
                args.get("limit", 8),
                args.get("language", "auto"),
                args.get("time_range", ""),
                args.get("engines", ""),
            )
        if tname == "web_fetch":
            return self.funnel.fetch(
                caller,
                args.get("url", ""),
                max_chars=args.get("max_chars", 12000),
                bypass_cache=bool(args.get("bypass_cache", False)),
                route=args.get("route", "auto"),
                tier=args.get("tier", "auto"),
                is_private=bool(args.get("private", False)),
            )
        if tname == "fetch_cached":
            return self.funnel.fetch_cached(
                caller,
                args.get("url", ""),
                max_chars=args.get("max_chars", 12000),
                max_age_sec=args.get("max_age_sec"),
            )
        if tname == "browser_render":
            tier = str(args.get("tier") or "l2").strip().lower()
            if tier not in ("l2", "l3"):
                return {"ok": False, "error": f"invalid browser_render tier: {tier} (expected l2 or l3)"}
            return self.funnel.fetch(
                caller,
                args.get("url", ""),
                max_chars=args.get("max_chars", 12000),
                bypass_cache=True,
                route=args.get("route", "auto"),
                tier=tier,
                is_private=bool(args.get("private", False)),
                screenshot=bool(args.get("screenshot", False)),
            )
        if tname == "batch_fetch":
            return run_batch_fetch(
                self.funnel,
                caller,
                args.get("urls") or [],
                max_chars=args.get("max_chars", 8000),
                route=args.get("route", "auto"),
                tier=args.get("tier", "auto"),
                concurrency=args.get("concurrency", 4),
                is_private=bool(args.get("private", False)),
            )
        if tname == "site_map":
            return run_site_map(
                self.funnel,
                caller,
                args.get("url", ""),
                limit=args.get("limit", 50),
                include_subdomains=bool(args.get("include_subdomains", False)),
                route=args.get("route", "auto"),
            )
        if tname == "vertical_search":
            return run_vertical_search(
                self.search,
                caller,
                args.get("query", ""),
                vertical=args.get("vertical", "media_viral"),
                platforms=args.get("platforms"),
                limit=args.get("limit", 12),
                time_range=args.get("time_range", ""),
                language=args.get("language", "auto"),
            )
        if tname == "list_verticals":
            return {"ok": True, "verticals": list_verticals()}
        if tname == "extract_structured":
            return run_extract_structured(
                self.funnel,
                caller,
                args.get("url", ""),
                schema=args.get("schema"),
                route=args.get("route", "auto"),
                include_markdown=bool(args.get("include_markdown", False)),
                max_chars=args.get("max_chars", 8000),
            )
        if tname == "search_mcp_status":
            return build_status_payload(self.search, self.funnel, self.router, self.storage, caller=caller)
        return None


def make_handler(app: TrueSightApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send_json(
            self, code: int, obj: Any, extra_headers: list[tuple[str, str]] | None = None
        ) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for hk, hv in extra_headers or []:
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

        def _cookie_session_token(self) -> str:
            raw_cookie = str(self.headers.get("Cookie") or "")
            if not raw_cookie:
                return ""
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
            except Exception:
                return ""
            morsel = jar.get("truesight_session")
            return str(morsel.value).strip() if morsel else ""

        def _caller(self):
            auth_h = str(self.headers.get("Authorization") or "")
            caller = authenticate_bearer(auth_h, app.cfg)
            if caller is not None:
                return caller
            if auth_h.strip().lower().startswith("bearer "):
                cand = auth_h.strip()[7:].strip()
                caller = app.user_auth.authenticate_session(cand)
                if caller is not None:
                    return caller
            cookie_tok = self._cookie_session_token()
            if cookie_tok:
                return app.user_auth.authenticate_session(cookie_tok)
            return None

        def do_GET(self) -> None:
            clean = self.path.split("?", 1)[0].rstrip("/") or "/"
            if clean == "/health":
                self._send_json(HTTPStatus.OK, build_health_payload(app.search))
                return
            ui_res = handle_console_get(
                self.path, app.web_dir, self._caller(), app.search, app.funnel, app.router, app.storage
            )
            if ui_res is not None:
                code, ctype, payload = ui_res
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:
            clean = self.path.split("?", 1)[0].rstrip("/")
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(length, 2 * 1024 * 1024))
            try:
                req = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                )
                return

            if clean == "/api/auth/login":
                res = app.user_auth.login(req.get("username", ""), req.get("password", ""))
                if not res.get("ok"):
                    self._send_json(HTTPStatus.UNAUTHORIZED, res)
                    return
                cookie = (
                    f"truesight_session={res['session_token']}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                )
                self._send_json(HTTPStatus.OK, res, extra_headers=[("Set-Cookie", cookie)])
                return

            if clean == "/api/auth/logout":
                auth_h = str(self.headers.get("Authorization") or "").strip()
                tok = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else self._cookie_session_token()
                app.user_auth.logout(tok)
                clear_cookie = "truesight_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                self._send_json(HTTPStatus.OK, {"ok": True}, extra_headers=[("Set-Cookie", clear_cookie)])
                return

            caller = self._caller()
            if caller is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
                return

            if clean.startswith("/api/"):
                ui_post = handle_console_post(clean, req, caller, app.search, app.funnel, app.storage)
                if ui_post is not None:
                    self._send_json(ui_post[0], ui_post[1])
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
                return

            if clean != "/mcp":
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
                return

            rid = req.get("id")
            method = str(req.get("method") or "")
            params = req.get("params") or {}
            if method == "initialize":
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "truesight-mcp", "version": __version__},
                        },
                    },
                )
                return
            if method == "notifications/initialized":
                self.send_response(HTTPStatus.ACCEPTED)
                self.end_headers()
                return
            if method == "tools/list":
                self._send_json(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS_SCHEMA}})
                return
            if method == "tools/call":
                tname = str(params.get("name") or "")
                args = params.get("arguments") or {}
                try:
                    res = app.dispatch_tool(tname, args, caller)
                    if res is None:
                        self._send_json(
                            200,
                            {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}},
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
                        },
                    )
                except Exception as exc:
                    self._send_json(
                        200,
                        {"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": f"Error: {exc}"}]}},
                    )
                return
            self._send_json(
                200,
                {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}},
            )

    return Handler


def main() -> None:
    cfg = TrueSightConfig.from_env()
    app = TrueSightApp(cfg)
    srv = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(app))
    print(f"truesight-mcp v{__version__} listening on http://{cfg.host}:{cfg.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
