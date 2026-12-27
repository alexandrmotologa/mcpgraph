"""Anti-SSRF URL validation and bounded safe probing for custom external MCP endpoints."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

from mcpgraph.config import MAX_REMOTE_BODY_BYTES, REMOTE_TIMEOUT_SEC

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped_deny = _is_disallowed_ip(ip_obj.ipv4_mapped)
        if mapped_deny:
            return f"IPv4-mapped IPv6 ({ip_obj.ipv4_mapped}): {mapped_deny}"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _METADATA_NET:
            return "cloud metadata / link-local address range blocked"
        if ip_obj in _CGNAT_NET:
            return "CGNAT address range blocked"
    if ip_obj.is_loopback:
        return "loopback address blocked"
    if ip_obj.is_link_local:
        return "link-local address blocked"
    if ip_obj.is_multicast:
        return "multicast address blocked"
    if ip_obj.is_unspecified:
        return "unspecified address blocked"
    if ip_obj.is_reserved:
        return "reserved address blocked"
    if ip_obj.is_private:
        return "private RFC1918/ULA address blocked"
    return None


def validate_external_mcp_url(raw_url: str) -> dict[str, Any]:
    """Validate URL scheme, credentials, and resolved IP addresses against SSRF."""
    url = raw_url.strip()
    parsed = urlparse(url)
    reasons: list[str] = []

    if parsed.scheme.lower() != "https":
        reasons.append("Only HTTPS endpoints are permitted for external MCP servers.")
    if parsed.username or parsed.password:
        reasons.append("Embedded credentials in URLs are not allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        reasons.append("URL must include a valid hostname.")
    elif host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        reasons.append(f"Hostname '{host}' is blocked by SSRF policy.")

    resolved_ips: list[str] = []
    if host and host not in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        # Always evaluate literal IP or DNS targets so all violations surface together.
        try:
            literal_ip = ipaddress.ip_address(host)
            resolved_ips.append(str(literal_ip))
            deny = _is_disallowed_ip(literal_ip)
            if deny:
                reasons.append(f"{literal_ip}: {deny}")
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                reasons.append(f"DNS resolution failed for '{host}': {exc}")
                infos = []
            seen: set[str] = set()
            for info in infos:
                addr = info[4][0]
                if addr in seen:
                    continue
                seen.add(addr)
                resolved_ips.append(addr)
                try:
                    ip_obj = ipaddress.ip_address(addr)
                    deny = _is_disallowed_ip(ip_obj)
                    if deny:
                        reasons.append(f"{addr}: {deny}")
                except ValueError:
                    reasons.append(f"Invalid resolved IP '{addr}'.")

    return {
        "url": url,
        "hostname": host,
        "allowed": len(reasons) == 0,
        "resolved_ips": resolved_ips,
        "reasons": reasons,
        "max_body_bytes": MAX_REMOTE_BODY_BYTES,
        "timeout_sec": REMOTE_TIMEOUT_SEC,
        "redirects_allowed": False,
    }


async def probe_external_mcp_url(raw_url: str) -> dict[str, Any]:
    """Validate URL against SSRF and perform a bounded, no-redirect HTTPS probe."""
    check = validate_external_mcp_url(raw_url)
    if not check["allowed"]:
        return {**check, "probed": False}

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=REMOTE_TIMEOUT_SEC,
        ) as client:
            async with client.stream("GET", check["url"]) as resp:
                total = 0
                truncated = False
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_REMOTE_BODY_BYTES:
                        truncated = True
                        break
                return {
                    **check,
                    "probed": True,
                    "http_status": resp.status_code,
                    "bytes_read": min(total, MAX_REMOTE_BODY_BYTES),
                    "truncated": truncated,
                    "content_type": resp.headers.get("content-type", ""),
                }
    except httpx.HTTPError as exc:
        return {
            **check,
            "probed": True,
            "error": str(exc),
        }
