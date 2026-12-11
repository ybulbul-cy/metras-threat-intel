"""IoC normalisation by type, applied before the uniqueness check (SRS 3.4 / data model).

- ip: canonical form by family; IPv4-mapped IPv6 becomes IPv4; only globally routable addresses are accepted
- domain: IDNA (UTS-46) to ASCII, lower case, no trailing dot, at least two labels
- url: scheme and host lower-cased (IDNA), default port and fragment dropped, query removed because it often
  carries a victim's token; the path is kept as written
- hash: hex, lower case; only MD5/SHA-1/SHA-256/SHA-512 lengths; a declared algorithm must match the length
- email: the domain part is normalised like a domain; the local part is kept exactly (no lower-casing or dot
  removal, since that is provider specific)
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import idna

TYPES = ("ip", "domain", "url", "hash", "email")
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
LOCAL_PART = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$")


class InvalidIoc(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _domain(value: str) -> str:
    v = value.strip().rstrip(".")
    if not v or len(v) > 253:
        raise InvalidIoc("invalid_domain", "Domain is empty or too long")
    try:
        ascii_ = idna.encode(v, uts46=True).decode() if any(ord(c) > 127 for c in v) else v.lower()
    except idna.IDNAError:
        raise InvalidIoc("invalid_domain", "Domain is not a valid internationalised name")
    labels = ascii_.split(".")
    if len(labels) < 2 or not all(LABEL.match(label) for label in labels) or labels[-1].isdigit():
        raise InvalidIoc("invalid_domain", "Domain must have at least two valid labels")
    return ascii_


def _ip(value: str) -> tuple[str, dict]:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        raise InvalidIoc("invalid_ip", "Not an IPv4 or IPv6 address")
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast:
        raise InvalidIoc("ip_not_public", "Private, local and reserved addresses are not accepted as shared IoCs")
    return ip.compressed, {"ip_version": ip.version}


def _url(value: str) -> tuple[str, dict]:
    v = value.strip()
    if len(v) > 2048 or any(ord(c) < 33 for c in v):
        raise InvalidIoc("invalid_url", "URL is too long or contains spaces")
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        raise InvalidIoc("invalid_url", "URL cannot be parsed")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise InvalidIoc("invalid_url", "Only http(s) URLs with a host and without credentials")
    try:
        host, _ = _ip(parts.hostname)
        host = f"[{host}]" if ":" in host else host
    except InvalidIoc as exc:
        if exc.code == "ip_not_public":
            raise
        host = _domain(parts.hostname)
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    return f"{scheme}://{host}{parts.path or '/'}", {"query_removed": bool(parts.query)}


def _hash(value: str, algorithm: str | None) -> tuple[str, dict]:
    v = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", v) or len(v) not in HASH_LEN:
        raise InvalidIoc("invalid_hash", "Hash must be hex MD5, SHA-1, SHA-256 or SHA-512")
    algo = HASH_LEN[len(v)]
    if algorithm and algorithm.lower().replace("-", "") != algo:
        raise InvalidIoc("hash_algorithm_mismatch", f"Length fits {algo}, not {algorithm}")
    return v, {"hash_algorithm": algo}


def _email(value: str) -> tuple[str, dict]:
    v = value.strip()
    if v.count("@") != 1:
        raise InvalidIoc("invalid_email", "Email must contain exactly one @")
    local, domain = v.split("@")
    if not LOCAL_PART.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise InvalidIoc("invalid_email", "Email local part is not valid")
    return f"{local}@{_domain(domain)}", {}


def normalize(kind: str, value: str, *, hash_algorithm: str | None = None) -> tuple[str, dict]:
    if kind not in TYPES:
        raise InvalidIoc("invalid_type", "Unknown IoC type")
    if not isinstance(value, str) or not value.strip():
        raise InvalidIoc("invalid_value", "Value is empty")
    if kind == "ip":
        return _ip(value)
    if kind == "domain":
        return _domain(value), {}
    if kind == "url":
        return _url(value)
    if kind == "hash":
        return _hash(value, hash_algorithm)
    return _email(value)
