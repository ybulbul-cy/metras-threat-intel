"""Outbound HTTP with SSRF protection.

Rules: http(s) only, no userinfo, every resolved address must be public, the connection goes to the
address that was checked (no second DNS lookup), redirects are never followed, bodies and time are
bounded. Test allowances (MTR_EGRESS_ALLOW_CIDRS / MTR_EGRESS_ALLOW_HTTP) are refused in prod.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "100::/64",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8")]
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.com"}


class EgressDenied(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class EgressPolicy:
    allow_cidrs: list[str]
    allow_http: bool = False
    timeout: float = 10.0
    max_bytes: int = 1_000_000

    def networks(self):
        return [ipaddress.ip_network(c, strict=False) for c in self.allow_cidrs]


def ip_is_public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified or not ip.is_global):
        return False
    return not any(ip in n for n in EXTRA_BLOCKED if n.version == ip.version)


def check_address(ip_text: str, policy: EgressPolicy) -> ipaddress._BaseAddress:
    ip = ipaddress.ip_address(ip_text.split("%")[0])
    if any(ip in n for n in policy.networks() if n.version == ip.version):
        return ip
    if not ip_is_public(ip):
        raise EgressDenied("non_public_address")
    return ip


def validate_url(url: str, policy: EgressPolicy, *, max_len: int = 2048):
    if len(url) > max_len:
        raise EgressDenied("url_too_long")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http") or (scheme == "http" and not policy.allow_http):
        raise EgressDenied("scheme_not_allowed")
    if parts.username or parts.password or "@" in parts.netloc:
        raise EgressDenied("userinfo_not_allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise EgressDenied("missing_host")
    if host in METADATA_HOSTS or host.endswith(".internal") or host == "localhost" or host.endswith(".localhost"):
        raise EgressDenied("internal_hostname")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        raise EgressDenied("bad_port")
    return parts, scheme, host, port


def resolve(host: str, port: int, policy: EgressPolicy) -> list[str]:
    try:
        ipaddress.ip_address(host)
        candidates = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise EgressDenied("dns_failure")
        candidates = sorted({info[4][0] for info in infos})
    if not candidates:
        raise EgressDenied("dns_failure")
    for c in candidates:  # every address must pass, so a mixed answer cannot slip through
        check_address(c, policy)
    return candidates


def safe_request(method: str, url: str, policy: EgressPolicy, *, headers: dict | None = None,
                 content: bytes | None = None) -> httpx.Response:
    parts, scheme, host, port = validate_url(url, policy)
    addresses = resolve(host, port, policy)
    ip = addresses[0]
    ip_literal = f"[{ip}]" if ":" in ip else ip
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    target = f"{scheme}://{ip_literal}:{port}{path}"
    hdrs = {"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": "mtr-egress/1.0"}
    hdrs.update(headers or {})
    with httpx.Client(timeout=policy.timeout, follow_redirects=False, trust_env=False) as client:
        req = client.build_request(method, target, headers=hdrs, content=content,
                                   extensions={"sni_hostname": host} if scheme == "https" else {})
        resp = client.send(req, stream=True)
        try:
            body = b""
            for chunk in resp.iter_bytes():
                body += chunk
                if len(body) > policy.max_bytes:
                    raise EgressDenied("response_too_large")
        finally:
            resp.close()
        resp._content = body  # noqa: SLF001 - body was already bounded above
        return resp
