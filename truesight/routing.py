"""Exit pool router enforcing compliance isolation between internal mobile and commercial pools."""
from __future__ import annotations

import socket
import urllib.parse
from dataclasses import dataclass

from truesight.config import TrueSightConfig
from truesight.security import CallerIdentity

POOL_DATACENTER = "datacenter"
POOL_INTERNAL_MOBILE = "internal_mobile"
POOL_COMMERCIAL_RES = "commercial_res"


@dataclass(frozen=True)
class RoutePlan:
    primary_pool: str
    primary_proxy: str
    fallback_pool: str = ""
    fallback_proxy: str = ""


def _proxy_reachable(proxy_url: str, timeout: float = 0.4) -> bool:
    if not proxy_url:
        return False
    try:
        u = urllib.parse.urlparse(proxy_url)
        host = u.hostname or "127.0.0.1"
        port = u.port or (1080 if u.scheme.startswith("socks") else 8080)
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


class ExitPoolRouter:
    """Resolve compliant primary + fallback exit pools for a given caller and target URL."""

    def __init__(self, cfg: TrueSightConfig) -> None:
        self.cfg = cfg

    def pool_health(self) -> dict[str, dict[str, object]]:
        return {
            POOL_DATACENTER: {"configured": True, "ready": True, "scope": "all"},
            POOL_INTERNAL_MOBILE: {
                "configured": bool(self.cfg.internal_mobile_proxy),
                "ready": _proxy_reachable(self.cfg.internal_mobile_proxy),
                "scope": "internal_only",
            },
            POOL_COMMERCIAL_RES: {
                "configured": bool(self.cfg.commercial_res_proxy),
                "ready": _proxy_reachable(self.cfg.commercial_res_proxy),
                "scope": "all",
            },
        }

    def prefers_residential(self, raw_url: str) -> bool:
        host = (urllib.parse.urlparse(raw_url).hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in self.cfg.residential_domains)

    def resolve(self, raw_url: str, requested_route: str, caller: CallerIdentity) -> tuple[RoutePlan | None, str]:
        mode = str(requested_route or "auto").strip().lower()
        if mode in ("direct", POOL_DATACENTER):
            return RoutePlan(primary_pool=POOL_DATACENTER, primary_proxy=""), ""

        if mode in ("exit_node", POOL_INTERNAL_MOBILE):
            if not caller.allow_internal_mobile_pool:
                return None, "compliance policy forbids commercial tenants from using internal_mobile pool"
            if not _proxy_reachable(self.cfg.internal_mobile_proxy):
                return None, "internal_mobile exit pool is not reachable"
            return RoutePlan(
                primary_pool=POOL_INTERNAL_MOBILE,
                primary_proxy=self.cfg.internal_mobile_proxy,
            ), ""

        if mode == POOL_COMMERCIAL_RES:
            if not _proxy_reachable(self.cfg.commercial_res_proxy):
                return None, "commercial_res exit pool is not configured or reachable"
            return RoutePlan(
                primary_pool=POOL_COMMERCIAL_RES,
                primary_proxy=self.cfg.commercial_res_proxy,
            ), ""

        # Auto mode: pick residential pool allowed for this caller
        res_pool = ""
        res_proxy = ""
        if (
            caller.allow_internal_mobile_pool
            and self.cfg.internal_mobile_proxy
            and _proxy_reachable(self.cfg.internal_mobile_proxy)
        ):
            res_pool = POOL_INTERNAL_MOBILE
            res_proxy = self.cfg.internal_mobile_proxy
        elif self.cfg.commercial_res_proxy and _proxy_reachable(self.cfg.commercial_res_proxy):
            res_pool = POOL_COMMERCIAL_RES
            res_proxy = self.cfg.commercial_res_proxy

        if res_pool and self.prefers_residential(raw_url):
            return RoutePlan(
                primary_pool=res_pool,
                primary_proxy=res_proxy,
                fallback_pool=POOL_DATACENTER,
                fallback_proxy="",
            ), ""

        return RoutePlan(
            primary_pool=POOL_DATACENTER,
            primary_proxy="",
            fallback_pool=res_pool,
            fallback_proxy=res_proxy,
        ), ""
