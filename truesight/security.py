"""Security primitives: per-hop SSRF guard, multi-tenant API key auth, and privacy checks."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import socket
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from truesight.config import TrueSightConfig

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class CallerIdentity:
    key_id: str
    tenant_type: str  # "internal" | "commercial"
    role: str  # "admin" | "member" | "client"
    rate_limit_rpm: int = 120

    @property
    def allow_internal_mobile_pool(self) -> bool:
        """Hard compliance boundary: personal SIM mobile exit nodes are internal-only."""
        return self.tenant_type == "internal"


def resolve_safe_public_url(raw_url: str) -> tuple[bool, str, str]:
    """Validate URL scheme, hostname, and ALL resolved IPs against SSRF.

    Returns (ok, reason, pinned_ip) so callers can pin the validated IP and prevent DNS rebinding TOCTOU.
    """
    u = urllib.parse.urlparse(str(raw_url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        return False, "only http/https URLs with a valid hostname are allowed", ""
    host = u.hostname.strip().lower()
    if (
        host in ("localhost", "localhost.localdomain", "metadata.google.internal")
        or host.endswith((".local", ".internal", ".localhost"))
    ):
        return False, "local/internal hostnames are blocked", ""
    try:
        infos = socket.getaddrinfo(
            host, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP
        )
    except Exception as exc:
        return False, f"DNS resolution failed: {exc}", ""
    if not infos:
        return False, "DNS returned no addresses", ""
    pinned_ip = ""
    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET)
        ):
            return False, f"SSRF guard blocked non-public IP: {ip_str}", ""
        if not pinned_ip:
            pinned_ip = ip_str
    return True, "ok", pinned_ip


def is_safe_public_url(raw_url: str) -> tuple[bool, str]:
    """Validate URL scheme, hostname, and resolved IPs against SSRF and cloud metadata ranges."""
    ok, reason, _ = resolve_safe_public_url(raw_url)
    return ok, reason


def _load_master_token(cfg: TrueSightConfig) -> str:
    env_tok = os.environ.get("TRUESIGHT_MASTER_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if cfg.token_file.is_file():
        return cfg.token_file.read_text(encoding="utf-8").strip()
    return ""


def _load_api_keys(keys_file: Path) -> list[dict]:
    if not keys_file.is_file():
        return []
    try:
        data = json.loads(keys_file.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else data.get("keys", [])
    except Exception:
        return []


def authenticate_bearer(auth_header: str, cfg: TrueSightConfig) -> CallerIdentity | None:
    """Authenticate strict Bearer token against master internal token or multi-tenant api_keys.json."""
    raw = str(auth_header or "").strip()
    if not raw.lower().startswith("bearer "):
        return None
    cand = raw[7:].strip()
    if not cand:
        return None

    master = _load_master_token(cfg)
    if master and hmac.compare_digest(cand, master):
        return CallerIdentity(key_id="master", tenant_type="internal", role="admin", rate_limit_rpm=600)

    for entry in _load_api_keys(cfg.api_keys_file):
        if not isinstance(entry, dict) or not entry.get("enabled", True):
            continue
        secret = str(entry.get("token") or "")
        if secret and hmac.compare_digest(cand, secret):
            ttype = str(entry.get("tenant_type") or "commercial").strip().lower()
            if ttype not in ("internal", "commercial"):
                ttype = "commercial"
            return CallerIdentity(
                key_id=str(entry.get("key_id") or "unknown"),
                tenant_type=ttype,
                role=str(entry.get("role") or "client"),
                rate_limit_rpm=int(entry.get("rate_limit_rpm") or 60),
            )
    return None
