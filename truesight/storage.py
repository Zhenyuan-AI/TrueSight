"""SQLite WAL shared cache (with URL normalization + content SHA256) and usage metering ledger."""
from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import time
import urllib.parse
from pathlib import Path
from typing import Any

TRACKING_PARAMS = frozenset(
    {
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "spm", "fbclid", "gclid", "mc_cid", "mc_eid",
    }
)

SENSITIVE_PARAM_EXACT = frozenset(
    {
        "auth", "authorization", "key", "pass", "pwd", "otp", "totp", "mfa", "pin",
        "sig", "sid", "jwt", "bearer", "code", "cookie", "session", "sessionid",
        "credential", "credentials", "apikey", "xapikey",
    }
)
SENSITIVE_PARAM_SUBSTRINGS = (
    "token", "secret", "signature", "password", "passwd", "apikey", "authorization", "credential",
)


def has_sensitive_url_parts(raw_url: str) -> bool:
    """Detect userinfo credentials or auth/signature/OTP/API-key query params (normalizing - and _)."""
    u = urllib.parse.urlsplit(str(raw_url or "").strip())
    if u.username or u.password:
        return True
    for k, _ in urllib.parse.parse_qsl(u.query, keep_blank_values=True):
        kl = k.strip().lower().replace("-", "").replace("_", "")
        if kl in SENSITIVE_PARAM_EXACT or any(sub in kl for sub in SENSITIVE_PARAM_SUBSTRINGS):
            return True
    return False


def normalize_url(raw_url: str) -> str:
    """Canonicalize URL by stripping fragments and pure ad-tracking params while preserving business params."""
    u = urllib.parse.urlsplit(str(raw_url or "").strip())
    scheme = u.scheme.lower()
    netloc = u.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    q_pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS
    ]
    q_pairs.sort()
    query = urllib.parse.urlencode(q_pairs)
    path = u.path if u.path else "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def content_sha256(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


class TrueSightStorage:
    """Shared read-only deduplication cache + commercial usage metering store."""

    def __init__(self, db_path: Path, cache_ttl_sec: int = 3600) -> None:
        self.db_path = db_path
        self.cache_ttl_sec = cache_ttl_sec
        self._init_db()

    @contextlib.contextmanager
    def _connect(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS shared_cache ("
                "url_hash TEXT PRIMARY KEY, cache_scope TEXT NOT NULL DEFAULT 'commercial', "
                "norm_url TEXT, final_url TEXT, title TEXT, "
                "content TEXT, content_sha256 TEXT, layer_used TEXT, exit_pool TEXT, "
                "extractor TEXT, fetched_at REAL)"
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(shared_cache)").fetchall()}
            if "cache_scope" not in cols:
                conn.execute("ALTER TABLE shared_cache ADD COLUMN cache_scope TEXT NOT NULL DEFAULT 'commercial'")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS usage_meter ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, key_id TEXT, tenant_type TEXT, "
                "tool TEXT, layer TEXT, exit_pool TEXT, cache_hit INTEGER, ok INTEGER, "
                "latency_ms REAL, chars INTEGER)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_usage_ts ON usage_meter(ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_usage_key_ts ON usage_meter(key_id, ts)")
            conn.commit()

    @staticmethod
    def _scope_for_exit_pool(exit_pool: str) -> str:
        ep = str(exit_pool or "").lower()
        return "internal" if "internal_mobile" in ep else "commercial"

    @staticmethod
    def _cache_key(norm_url: str, cache_scope: str) -> str:
        return hashlib.sha256(f"{cache_scope}:{norm_url}".encode("utf-8")).hexdigest()

    def get_cached(
        self,
        raw_url: str,
        max_age_sec: int | None = None,
        tenant_type: str = "commercial",
    ) -> dict[str, Any] | None:
        """Read cache respecting compliance isolation: commercial tenants NEVER read internal_mobile entries."""
        if has_sensitive_url_parts(raw_url):
            return None
        norm = normalize_url(raw_url)
        ttl = self.cache_ttl_sec if max_age_sec is None else int(max_age_sec)
        if ttl <= 0:
            return None
        now = time.time()
        scopes = ("internal", "commercial") if str(tenant_type).lower() == "internal" else ("commercial",)
        with self._connect() as conn:
            for scope in scopes:
                uhash = self._cache_key(norm, scope)
                row = conn.execute(
                    "SELECT norm_url, final_url, title, content, content_sha256, layer_used, "
                    "exit_pool, extractor, fetched_at, cache_scope FROM shared_cache WHERE url_hash=?",
                    (uhash,),
                ).fetchone()
                if not row:
                    continue
                if scope == "commercial" and "internal_mobile" in str(row[6] or "").lower():
                    continue
                if (now - float(row[8])) > ttl:
                    continue
                return {
                    "norm_url": row[0],
                    "final_url": row[1],
                    "title": row[2],
                    "content": row[3],
                    "content_sha256": row[4],
                    "layer_used": row[5],
                    "exit_pool": row[6],
                    "extractor": row[7],
                    "fetched_at": float(row[8]),
                    "cache_scope": row[9],
                }
        return None

    def put_cached(
        self,
        raw_url: str,
        final_url: str,
        title: str,
        content: str,
        layer_used: str,
        exit_pool: str,
        extractor: str,
        is_private: bool = False,
    ) -> str:
        """Persist public fetch result into scope-isolated shared cache. Private/sensitive pages are never cached and evict prior entries."""
        digest = content_sha256(content)
        norm = normalize_url(raw_url)
        sensitive = is_private or has_sensitive_url_parts(raw_url) or has_sensitive_url_parts(final_url)
        if sensitive:
            with self._connect() as conn:
                conn.execute("DELETE FROM shared_cache WHERE norm_url=?", (norm,))
            return digest
        if not content.strip():
            return digest
        scope = self._scope_for_exit_pool(exit_pool)
        uhash = self._cache_key(norm, scope)
        with self._connect() as conn:
            conn.execute(
                "REPLACE INTO shared_cache "
                "(url_hash, cache_scope, norm_url, final_url, title, content, content_sha256, "
                "layer_used, exit_pool, extractor, fetched_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (uhash, scope, norm, final_url, title, content, digest, layer_used, exit_pool, extractor, time.time()),
            )
            conn.commit()
        return digest

    def list_recent_cache(
        self, limit: int = 25, tenant_type: str = "commercial"
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 100))
        is_internal = str(tenant_type).lower() == "internal"
        with self._connect() as conn:
            if is_internal:
                rows = conn.execute(
                    "SELECT norm_url, title, LENGTH(content), layer_used, exit_pool, fetched_at "
                    "FROM shared_cache ORDER BY fetched_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT norm_url, title, LENGTH(content), layer_used, exit_pool, fetched_at "
                    "FROM shared_cache WHERE cache_scope='commercial' "
                    "AND LOWER(COALESCE(exit_pool,'')) NOT LIKE '%internal_mobile%' "
                    "ORDER BY fetched_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
        return [
            {
                "url": r[0],
                "title": r[1],
                "chars": int(r[2] or 0),
                "layer_used": r[3],
                "exit_pool": r[4],
                "fetched_at": float(r[5]),
            }
            for r in rows
        ]

    def clear_cache(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM shared_cache")
            conn.commit()
            return int(cur.rowcount or 0)

    def cache_count(self, tenant_type: str = "internal") -> int:
        is_internal = str(tenant_type).lower() == "internal"
        with self._connect() as conn:
            if is_internal:
                return int(conn.execute("SELECT COUNT(*) FROM shared_cache").fetchone()[0])
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM shared_cache WHERE cache_scope='commercial' "
                    "AND LOWER(COALESCE(exit_pool,'')) NOT LIKE '%internal_mobile%'"
                ).fetchone()[0]
            )

    def record_usage(
        self,
        *,
        key_id: str,
        tenant_type: str,
        tool: str,
        layer: str = "",
        exit_pool: str = "",
        cache_hit: bool = False,
        ok: bool = True,
        latency_ms: float = 0.0,
        chars: int = 0,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO usage_meter "
                "(ts, key_id, tenant_type, tool, layer, exit_pool, cache_hit, ok, latency_ms, chars) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(), key_id, tenant_type, tool, layer, exit_pool,
                    1 if cache_hit else 0, 1 if ok else 0, float(latency_ms), int(chars),
                ),
            )
            conn.commit()

    def usage_by_key(
        self, window_sec: int = 86400, key_id: str | None = None
    ) -> list[dict[str, Any]]:
        cutoff = time.time() - window_sec
        with self._connect() as conn:
            if key_id is not None:
                rows = conn.execute(
                    "SELECT key_id, tenant_type, COUNT(*), "
                    "SUM(CASE WHEN tool='web_search' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN tool IN ('web_fetch','browser_render','fetch_cached') THEN 1 ELSE 0 END), "
                    "SUM(cache_hit), SUM(ok), AVG(latency_ms), SUM(chars) "
                    "FROM usage_meter WHERE ts >= ? AND key_id = ? GROUP BY key_id, tenant_type",
                    (cutoff, key_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT key_id, tenant_type, COUNT(*), "
                    "SUM(CASE WHEN tool='web_search' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN tool IN ('web_fetch','browser_render','fetch_cached') THEN 1 ELSE 0 END), "
                    "SUM(cache_hit), SUM(ok), AVG(latency_ms), SUM(chars) "
                    "FROM usage_meter WHERE ts >= ? GROUP BY key_id, tenant_type ORDER BY COUNT(*) DESC",
                    (cutoff,),
                ).fetchall()
        return [
            {
                "key_id": str(r[0] or "unknown"),
                "tenant_type": str(r[1] or "commercial"),
                "total_calls": int(r[2] or 0),
                "search_calls": int(r[3] or 0),
                "fetch_calls": int(r[4] or 0),
                "cache_hits": int(r[5] or 0),
                "ok_calls": int(r[6] or 0),
                "avg_latency_ms": round(float(r[7] or 0.0), 1),
                "total_chars": int(r[8] or 0),
            }
            for r in rows
        ]

    def usage_summary(
        self, window_sec: int = 86400, key_id: str | None = None
    ) -> dict[str, Any]:
        cutoff = time.time() - window_sec
        with self._connect() as conn:
            if key_id is not None:
                row = conn.execute(
                    "SELECT COUNT(*), SUM(CASE WHEN tool='web_search' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN tool IN ('web_fetch','browser_render','fetch_cached') THEN 1 ELSE 0 END), "
                    "SUM(cache_hit), AVG(CASE WHEN tool='web_search' THEN latency_ms END) "
                    "FROM usage_meter WHERE ts >= ? AND key_id = ?",
                    (cutoff, key_id),
                ).fetchone()
                by_layer = conn.execute(
                    "SELECT layer, COUNT(*) FROM usage_meter WHERE ts >= ? AND key_id = ? AND layer != '' GROUP BY layer",
                    (cutoff, key_id),
                ).fetchall()
            else:
                row = conn.execute(
                    "SELECT COUNT(*), SUM(CASE WHEN tool='web_search' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN tool IN ('web_fetch','browser_render','fetch_cached') THEN 1 ELSE 0 END), "
                    "SUM(cache_hit), AVG(CASE WHEN tool='web_search' THEN latency_ms END) "
                    "FROM usage_meter WHERE ts >= ?",
                    (cutoff,),
                ).fetchone()
                by_layer = conn.execute(
                    "SELECT layer, COUNT(*) FROM usage_meter WHERE ts >= ? AND layer != '' GROUP BY layer",
                    (cutoff,),
                ).fetchall()
        return {
            "window_hours": round(window_sec / 3600, 1),
            "total_calls": int(row[0] or 0),
            "search_calls": int(row[1] or 0),
            "fetch_calls": int(row[2] or 0),
            "cache_hits": int(row[3] or 0),
            "avg_search_ms": round(float(row[4] or 0.0), 1),
            "by_layer": {str(k): int(v) for k, v in by_layer},
            "by_key": self.usage_by_key(window_sec, key_id=key_id),
        }
