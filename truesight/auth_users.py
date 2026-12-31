"""Password-based user authentication and SQLite WAL session store (stdlib PBKDF2-HMAC-SHA256)."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from truesight.security import CallerIdentity

PBKDF2_ITERATIONS = 200_000
SESSION_TTL_SEC = 7 * 86400
SESSION_PREFIX = "ts_sess_"


def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS
    )
    return dk.hex()


class UserAuthStore:
    """Manages human user accounts and opaque session tokens."""

    def __init__(self, db_path: Path, session_ttl_sec: int = SESSION_TTL_SEC) -> None:
        self.db_path = db_path
        self.session_ttl_sec = max(300, int(session_ttl_sec))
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
                "CREATE TABLE IF NOT EXISTS users ("
                "username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, salt TEXT NOT NULL, "
                "tenant_type TEXT NOT NULL DEFAULT 'commercial', role TEXT NOT NULL DEFAULT 'client', "
                "enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS user_sessions ("
                "token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, "
                "tenant_type TEXT NOT NULL, role TEXT NOT NULL, "
                "created_at REAL NOT NULL, expires_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_exp ON user_sessions(expires_at)"
            )

    def set_user(
        self,
        username: str,
        password: str,
        *,
        tenant_type: str = "commercial",
        role: str = "client",
        enabled: bool = True,
    ) -> dict[str, Any]:
        uname = str(username or "").strip().lower()
        pwd = str(password or "")
        if not uname or len(uname) < 2 or len(uname) > 64:
            raise ValueError("username must be 2-64 chars")
        if len(pwd) < 8:
            raise ValueError("password must be at least 8 chars")
        ttype = "internal" if str(tenant_type).strip().lower() == "internal" else "commercial"
        rval = str(role or "client").strip().lower()
        if rval not in ("admin", "member", "client"):
            rval = "client"
        salt = secrets.token_hex(16)
        phash = _hash_password(pwd, salt)
        with self._connect() as conn:
            conn.execute(
                "REPLACE INTO users (username, password_hash, salt, tenant_type, role, enabled, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (uname, phash, salt, ttype, rval, 1 if enabled else 0, time.time()),
            )
            # Revoke all existing sessions whenever password, role, tenant, or enabled status changes
            conn.execute("DELETE FROM user_sessions WHERE username=?", (uname,))
        return {"username": uname, "tenant_type": ttype, "role": rval, "enabled": enabled}

    def login(self, username: str, password: str) -> dict[str, Any]:
        uname = str(username or "").strip().lower()
        pwd = str(password or "")
        if not uname or not pwd:
            return {"ok": False, "error": "username and password are required"}
        with self._connect() as conn:
            row = conn.execute(
                "SELECT password_hash, salt, tenant_type, role, enabled FROM users WHERE username=?",
                (uname,),
            ).fetchone()
        if not row or not int(row[4]):
            return {"ok": False, "error": "invalid username or password"}
        cand = _hash_password(pwd, str(row[1]))
        if not hmac.compare_digest(cand, str(row[0])):
            return {"ok": False, "error": "invalid username or password"}

        raw_token = SESSION_PREFIX + secrets.token_urlsafe(32)
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = time.time()
        exp = now + self.session_ttl_sec
        with self._connect() as conn:
            conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (now,))
            conn.execute(
                "INSERT INTO user_sessions (token_hash, username, tenant_type, role, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (tok_hash, uname, str(row[2]), str(row[3]), now, exp),
            )
        return {
            "ok": True,
            "session_token": raw_token,
            "expires_at": int(exp),
            "user": {"username": uname, "tenant_type": str(row[2]), "role": str(row[3])},
        }

    def authenticate_session(self, raw_token: str) -> CallerIdentity | None:
        tok = str(raw_token or "").strip()
        if not tok.startswith(SESSION_PREFIX):
            return None
        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT s.username, u.tenant_type, u.role, s.expires_at, u.enabled, s.tenant_type, s.role "
                "FROM user_sessions s JOIN users u ON u.username = s.username "
                "WHERE s.token_hash=?",
                (tok_hash,),
            ).fetchone()
        if not row or not int(row[4]) or float(row[3]) < now:
            return None
        if str(row[1]) != str(row[5]) or str(row[2]) != str(row[6]):
            return None
        return CallerIdentity(
            key_id=f"user:{row[0]}",
            tenant_type=str(row[1]),
            role=str(row[2]),
            rate_limit_rpm=300 if str(row[1]) == "internal" else 60,
        )

    def logout(self, raw_token: str) -> bool:
        tok = str(raw_token or "").strip()
        if not tok:
            return False
        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM user_sessions WHERE token_hash=?", (tok_hash,))
            return int(cur.rowcount or 0) > 0


def _cli() -> None:
    from truesight.config import TrueSightConfig

    parser = argparse.ArgumentParser(description="TrueSight user account manager")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_set = sub.add_parser("set-user", help="Create or update a user password")
    p_set.add_argument("username")
    p_set.add_argument("--password", default="")
    p_set.add_argument("--tenant", default="internal", choices=("internal", "commercial"))
    p_set.add_argument("--role", default="admin", choices=("admin", "member", "client"))
    args = parser.parse_args()

    cfg = TrueSightConfig.from_env()
    store = UserAuthStore(cfg.cache_db)
    if args.cmd == "set-user":
        pwd = args.password or os.environ.get("TRUESIGHT_USER_PASSWORD", "")
        info = store.set_user(args.username, pwd, tenant_type=args.tenant, role=args.role)
        print(f"USER_SAVED username={info['username']} tenant={info['tenant_type']} role={info['role']}")


if __name__ == "__main__":
    _cli()
