"""Local URL parsing, normalisation, redaction and offline signals. Never makes a network call."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import idna

from . import psl
from .lookalike import scripts_of

MAX_URL = 2048
LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".corp", ".intranet")
TOKENISH = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-=.~%+]{16,}$")
EMAILISH = re.compile(r"[^\s/@]+@[^\s/@]+\.[^\s/@]+")
LURE_WORDS = ("login", "signin", "sign-in", "verify", "verification", "update", "secure", "account", "unlock",
              "confirm", "password", "wallet", "billing", "invoice", "refund", "reward", "bonus",
              "تحديث", "تسجيل", "تحقق", "حساب", "دخول", "استرداد")


class UrlRejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass
class ParsedUrl:
    scheme: str
    host_ascii: str
    host_unicode: str
    port: int | None
    path: str
    query: str
    ip: ipaddress._BaseAddress | None
    registrable_ascii: str | None
    registrable_unicode: str | None
    public_suffix: str | None
    display_url: str
    signals: list[dict] = field(default_factory=list)
    network_allowed: bool = True
    network_block_reason: str | None = None


def _host_to_ascii(host: str) -> str:
    host = host.rstrip(".").lower()
    if not host:
        raise UrlRejected("invalid_url", "URL has no host")
    if all(ord(c) < 128 for c in host):
        labels = host.split(".")
        for label in labels:
            if label.startswith("xn--"):
                try:
                    idna.decode(label)
                except idna.IDNAError:
                    raise UrlRejected("invalid_url", "Host contains an invalid punycode label")
        return host
    try:
        return idna.encode(host, uts46=True, transitional=False).decode()
    except idna.IDNAError:
        raise UrlRejected("invalid_url", "Host is not a valid internationalised domain name")


def _host_to_unicode(host_ascii: str) -> str:
    try:
        return idna.decode(host_ascii)
    except idna.IDNAError:
        return host_ascii


def _parse_ip(host: str) -> ipaddress._BaseAddress | None:
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    # Decimal, octal and hex forms such as 2130706433 or 0x7f.1 are how SSRF filters are usually bypassed.
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", h):
        parts = h.split(".")
        try:
            nums = [int(p, 16) if p.startswith("0x") else (int(p, 8) if len(p) > 1 and p.startswith("0") else int(p))
                    for p in parts]
        except ValueError:
            return None
        if len(nums) == 1:
            value = nums[0]
        else:
            value = 0
            for n in nums[:-1]:
                value = value * 256 + n
            value = value * (256 ** (4 - len(nums) + 1)) + nums[-1]
        if 0 <= value < 2 ** 32:
            return ipaddress.IPv4Address(value)
    return None


def redact_path(path: str) -> str:
    out = []
    for seg in path.split("/"):
        plain = unquote(seg)
        if TOKENISH.match(plain) or EMAILISH.search(plain):
            out.append("REDACTED")
        else:
            out.append(seg)
    return "/".join(out)


def redacted_url(scheme: str, host: str, port: int | None, path: str, query: str) -> str:
    netloc = host if port is None else f"{host}:{port}"
    netloc = f"[{host}]" + (f":{port}" if port else "") if ":" in host else netloc
    url = f"{scheme}://{netloc}{redact_path(path) or '/'}"
    if query:
        keys = [quote(k, safe="") for k, _ in parse_qsl(query, keep_blank_values=True)][:20]
        url += "?" + "&".join(f"{k}=REDACTED" for k in keys) if keys else "?REDACTED"
    return url


def parse(url: str) -> ParsedUrl:
    if len(url) > MAX_URL:
        raise UrlRejected("invalid_url", "URL is longer than 2048 characters")
    if any(ord(c) < 33 or ord(c) == 0x7F for c in url):
        raise UrlRejected("invalid_url", "URL contains spaces or control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise UrlRejected("invalid_url", "URL cannot be parsed")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlRejected("invalid_url", "Only http and https URLs are accepted")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UrlRejected("invalid_url", "URLs with embedded credentials are refused")
    raw_host = parts.hostname or ""
    if "%" in raw_host:
        raise UrlRejected("invalid_url", "Percent-encoded hosts are refused")
    ip = _parse_ip(raw_host)
    host_ascii = str(ip) if ip else _host_to_ascii(raw_host)
    host_unicode = host_ascii if ip else _host_to_unicode(host_ascii)
    if port in (80, 443) and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    lst = psl.load()
    registrable_ascii = registrable_unicode = suffix = None
    if not ip:
        suffix = lst.public_suffix(host_ascii)
        registrable_ascii = lst.registrable(host_ascii)
        registrable_unicode = _host_to_unicode(registrable_ascii) if registrable_ascii else None
    p = ParsedUrl(scheme, host_ascii, host_unicode, port, parts.path, parts.query, ip, registrable_ascii,
                  registrable_unicode, suffix, redacted_url(scheme, host_ascii, port, parts.path, parts.query))
    _local_signals(p, url)
    return p


def _sig(p: ParsedUrl, code: str, weight: float, en: str, ar: str, **evidence) -> None:
    p.signals.append({"code": code, "weight": weight, "explanation": {"en": en, "ar": ar}, "evidence": evidence})


def _local_signals(p: ParsedUrl, url: str) -> None:
    host = p.host_ascii
    if p.ip is not None:
        ip = p.ip.ipv4_mapped if isinstance(p.ip, ipaddress.IPv6Address) and p.ip.ipv4_mapped else p.ip
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved \
                or not ip.is_global:
            p.network_allowed, p.network_block_reason = False, "private_or_local_address"
            _sig(p, "private_or_local_address", 0.15, "The link points to a local or private network address; "
                 "no network lookup was made.", "الرابط يشير إلى عنوان محلي أو داخلي؛ لم يُجرَ أي اتصال شبكي.",
                 address_class="private_or_local")
        _sig(p, "ip_literal_host", 0.25, "The link uses a raw IP address instead of a domain name.",
             "الرابط يستخدم عنوان IP مباشرة بدل اسم نطاق.")
    elif host in LOCAL_NAMES or host.endswith(INTERNAL_SUFFIXES) or "." not in host:
        p.network_allowed, p.network_block_reason = False, "internal_hostname"
        _sig(p, "private_or_local_address", 0.15, "The link points to an internal host name; no network lookup "
             "was made.", "الرابط يشير إلى اسم مضيف داخلي؛ لم يُجرَ أي اتصال شبكي.", address_class="internal_name")
    elif p.registrable_ascii is None:
        p.network_allowed, p.network_block_reason = False, "public_suffix_only"
        _sig(p, "public_suffix_host", 0.2, "The host is a public suffix, not a registrable domain.",
             "المضيف لاحقة عامة وليس نطاقاً قابلاً للتسجيل.")
    if p.scheme == "http":
        _sig(p, "no_tls", 0.05, "The link does not use HTTPS. (HTTPS alone would not make it safe.)",
             "الرابط لا يستخدم HTTPS. (وجود HTTPS وحده لا يعني أن الموقع آمن.)")
    if p.port is not None:
        _sig(p, "non_standard_port", 0.1, "The link uses a non-standard port.", "الرابط يستخدم منفذاً غير معتاد.",
             port=p.port)
    if p.ip is None and any(label.startswith("xn--") for label in host.split(".")):
        scripts = set()
        for label in p.host_unicode.split("."):
            scripts |= scripts_of(label)
        mixed = len(scripts - {"DIGIT"}) > 1
        _sig(p, "idn_mixed_script" if mixed else "idn_host", 0.25 if mixed else 0.05,
             "The domain mixes writing systems, a common way to imitate a known name." if mixed else
             "The domain uses international characters (shown in its Unicode form).",
             "النطاق يخلط بين أنظمة كتابة مختلفة، وهي طريقة شائعة لتقليد اسم معروف." if mixed else
             "النطاق يستخدم أحرفاً دولية (معروضة بصيغتها الأصلية).",
             unicode_host=p.host_unicode, scripts=sorted(scripts))
    if p.registrable_ascii:
        sub = host[: -len(p.registrable_ascii)].rstrip(".")
        depth = len(sub.split(".")) if sub else 0
        if depth >= 4:
            _sig(p, "deep_subdomain", 0.1, "The link has an unusually deep chain of subdomains.",
                 "الرابط يحتوي سلسلة طويلة غير معتادة من النطاقات الفرعية.", depth=depth)
        if host.count("-") >= 3:
            _sig(p, "many_hyphens", 0.05, "The host name contains many hyphens.", "اسم المضيف يحتوي شرطات كثيرة.",
                 hyphens=host.count("-"))
    if len(url) > 120:
        _sig(p, "unusual_length", 0.05, "The link is unusually long.", "الرابط طويل بشكل غير معتاد.", length=len(url))
    lowered = unquote(p.path + "?" + p.query).lower() + " " + host
    lures = sorted({w for w in LURE_WORDS if w in lowered})
    if lures:
        _sig(p, "lure_words", 0.1, "The link contains words often used to lure people into entering data.",
             "الرابط يحتوي كلمات تُستخدم عادةً لاستدراج الأشخاص لإدخال بياناتهم.", words=lures[:5])
