#!/usr/bin/env python3
"""Scan every git-tracked file for things that look like committed secrets.

Exit 1 on any finding. Test fixtures that need a fake secret mark the line with `secret-scan: allow`."""
from __future__ import annotations

import math
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ED25519 )?PRIVATE KEY-----"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "metras api key": re.compile(r"\bmtr_(?:live|test)_[A-Za-z0-9_-]{20,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "password assignment": re.compile(r"""(?i)\b(?:password|passwd|secret|api_key|token)\s*[:=]\s*["'][^"'\s{}$<>]{8,}["']"""),
    "url credentials": re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]{4,}@"),
}
SKIP_SUFFIX = {".png", ".jpg", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".bundle"}
SKIP_FILES = {"frontend/package-lock.json"}


def entropy(s: str) -> float:
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s))


def main() -> int:
    files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout.split(b"\0")
    findings = []
    for raw in filter(None, files):
        rel = raw.decode()
        if Path(rel).suffix in SKIP_SUFFIX or rel in SKIP_FILES:
            continue
        name = Path(rel).name
        if name in {".env", "secrets.json"} or name.endswith((".pem", ".key", ".p12")):
            findings.append(f"{rel}: secret-bearing file is tracked")
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if "secret-scan: allow" in line:
                continue
            for label, rx in PATTERNS.items():
                m = rx.search(line)
                if m and not (label == "password assignment" and entropy(m.group(0)) < 3.0):
                    findings.append(f"{rel}:{no}: {label}")
    for f in findings:
        print(f)
    print(f"scanned {len([f for f in files if f])} tracked files, {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
