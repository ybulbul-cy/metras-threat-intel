"""Registrable-domain extraction from a pinned Public Suffix List file (no network access, ever)."""
from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

PSL_PATH = Path(__file__).resolve().parents[1] / "data" / "public_suffix_list.dat"
PSL_SHA256 = "b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38"


class PslError(Exception):
    pass


class PublicSuffixList:
    def __init__(self, text: str, version: str):
        self.version = version
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            rule = ".".join(_to_ascii(label) for label in rule.split(".") if label != "*") if "*" not in rule \
                else rule
            if rule.startswith("!"):
                self.exceptions.add(".".join(_to_ascii(p) for p in rule[1:].split(".")))
            elif rule.startswith("*."):
                self.wildcards.add(".".join(_to_ascii(p) for p in rule[2:].split(".")))
            else:
                self.rules.add(rule)

    def public_suffix(self, host: str) -> str:
        """Longest matching rule wins; exceptions remove one label; unlisted TLDs fall back to '*'."""
        labels = host.split(".")
        best = labels[-1:]
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.exceptions:
                return ".".join(labels[i + 1:])
            if candidate in self.rules and len(labels) - i > len(best):
                best = labels[i:]
            parent = ".".join(labels[i + 1:])
            if i + 1 < len(labels) and parent in self.wildcards and len(labels) - i > len(best):
                best = labels[i:]
        return ".".join(best)

    def registrable(self, host: str) -> str | None:
        """The public suffix plus one label, or None when the host itself is a public suffix."""
        suffix = self.public_suffix(host)
        if host == suffix:
            return None
        rest = host[: -(len(suffix) + 1)]
        return f"{rest.split('.')[-1]}.{suffix}"


def _to_ascii(label: str) -> str:
    try:
        return label.encode("idna").decode() if any(ord(c) > 127 for c in label) else label
    except UnicodeError:
        return label


@lru_cache(maxsize=1)
def load() -> PublicSuffixList:
    raw = PSL_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != PSL_SHA256:
        raise PslError("public suffix list does not match its pinned hash")
    text = raw.decode("utf-8")
    version = next((line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("// VERSION:")),
                   "unknown")
    return PublicSuffixList(text, version)
