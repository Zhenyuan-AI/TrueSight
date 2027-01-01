"""DNS-pinned, per-hop SSRF-validated HTTP fetch & fail-closed redirect preflight."""
from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Any

import httpx

from truesight.security import resolve_safe_public_url

try:
    from curl_cffi import requests as cffi_requests
except Exception:
    cffi_requests = None

_UNSET = object()


def _build_pinned_url(raw_url: str, pinned_ip: str) -> tuple[str, str, int]:
    """Rewrite URL authority to pinned_ip while returning (pinned_url, orig_host, port)."""
    u = urllib.parse.urlsplit(raw_url)
    host = (u.hostname or "").strip()
    port = u.port or (443 if u.scheme == "https" else 80)
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = (u.scheme == "https" and port == 443) or (u.scheme == "http" and port == 80)
    netloc = ip_host if default_port else f"{ip_host}:{port}"
    pinned_url = urllib.parse.urlunsplit((u.scheme, netloc, u.path, u.query, ""))
    return pinned_url, host, port


def single_hop_get(
    raw_url: str,
    pinned_ip: str,
    timeout: float,
    proxy_url: str = "",
    cffi_mod: Any = _UNSET,
    httpx_client_cls: Any = _UNSET,
) -> tuple[int, dict[str, str], str]:
    """Execute one non-redirecting HTTP GET pinned to the pre-validated IP (prevents DNS rebinding)."""
    cffi = cffi_requests if cffi_mod is _UNSET else cffi_mod
    client_cls = httpx.Client if httpx_client_cls is _UNSET else httpx_client_cls
    proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None

    if cffi is not None:
        kw: dict[str, Any] = {
            "impersonate": "chrome",
            "timeout": timeout,
            "allow_redirects": False,
            "proxies": proxies,
        }
        if not proxy_url and pinned_ip:
            u = urllib.parse.urlsplit(raw_url)
            host = (u.hostname or "").strip()
            port = u.port or (443 if u.scheme == "https" else 80)
            try:
                ipaddress.ip_address(host)
            except ValueError:
                kw["resolve"] = [f"{host}:{port}:{pinned_ip}"]
        resp = cffi.get(raw_url, **kw)
        return int(resp.status_code), {k.lower(): v for k, v in resp.headers.items()}, resp.text

    # httpx fallback: pin IP directly when no proxy is used (preserves Host header + TLS SNI)
    req_url = raw_url
    req_headers: dict[str, str] = {"User-Agent": "Mozilla/5.0"}
    extensions: dict[str, Any] = {}
    if not proxy_url and pinned_ip:
        u = urllib.parse.urlsplit(raw_url)
        orig_host = (u.hostname or "").strip()
        try:
            ipaddress.ip_address(orig_host)
        except ValueError:
            req_url, orig_host, _ = _build_pinned_url(raw_url, pinned_ip)
            req_headers["Host"] = u.netloc
            if u.scheme == "https":
                extensions["sni_hostname"] = orig_host

    with client_cls(timeout=timeout, follow_redirects=False, proxy=proxy_url or None) as client:
        call_kw: dict[str, Any] = {"headers": req_headers}
        if extensions:
            call_kw["extensions"] = extensions
        resp = client.get(req_url, **call_kw)
        return int(resp.status_code), {k.lower(): v for k, v in resp.headers.items()}, resp.text


def safe_http_get_chain(
    raw_url: str,
    max_redirects: int,
    timeout: float,
    proxy_url: str = "",
    resolve_fn: Any = None,
    cffi_mod: Any = _UNSET,
    httpx_client_cls: Any = _UNSET,
) -> tuple[int, str, str, str, str]:
    """Follow redirects hop-by-hop with DNS-pinned IP validation on every single hop."""
    resolver = resolve_safe_public_url if resolve_fn is None else resolve_fn
    current = raw_url
    for _ in range(max_redirects + 1):
        ok, reason, pinned_ip = resolver(current)
        if not ok:
            return 0, current, "", "", reason
        try:
            status, headers, text = single_hop_get(
                current,
                pinned_ip,
                timeout=timeout,
                proxy_url=proxy_url,
                cffi_mod=cffi_mod,
                httpx_client_cls=httpx_client_cls,
            )
        except Exception as exc:
            return 0, current, "", "", f"request failed: {exc}"
        if status in (301, 302, 303, 307, 308) and headers.get("location"):
            current = urllib.parse.urljoin(current, headers["location"].strip())
            continue
        return status, current, headers.get("content-type", ""), text, ""
    return 0, current, "", "", f"too many redirects (>{max_redirects})"


def preflight_redirect_chain_fail_closed(
    raw_url: str,
    max_redirects: int,
    timeout: float,
    proxy_url: str = "",
    resolve_fn: Any = None,
    cffi_mod: Any = _UNSET,
    httpx_client_cls: Any = _UNSET,
) -> tuple[bool, str, str, str]:
    """Resolve and SSRF-validate every redirect hop before L2/L3 browser dispatch (strictly fail-closed).

    Returns (ok, safe_url, pinned_ip, error_reason).
    """
    resolver = resolve_safe_public_url if resolve_fn is None else resolve_fn
    current = raw_url
    for _ in range(max_redirects + 1):
        ok, reason, pinned_ip = resolver(current)
        if not ok:
            return False, current, "", f"redirect blocked: {reason}"
        try:
            status, headers, _ = single_hop_get(
                current,
                pinned_ip,
                timeout=min(timeout, 10.0),
                proxy_url=proxy_url,
                cffi_mod=cffi_mod,
                httpx_client_cls=httpx_client_cls,
            )
        except Exception as exc:
            return False, current, "", f"preflight failed (fail-closed): {exc}"
        if status in (301, 302, 303, 307, 308) and headers.get("location"):
            nxt = urllib.parse.urljoin(current, headers["location"].strip())
            nxt_ok, nxt_reason, _ = resolver(nxt)
            if not nxt_ok:
                return False, nxt, "", f"redirect blocked before browser request: {nxt_reason}"
            current = nxt
            continue
        return True, current, pinned_ip, ""
    return False, current, "", f"too many redirects (>{max_redirects})"
