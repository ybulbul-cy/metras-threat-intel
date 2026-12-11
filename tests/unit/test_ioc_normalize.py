"""IoC normalisation (threat_intel) — pure unit tests."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "threat_intel"))

from threat_intel_svc.normalize import InvalidIoc, normalize  # noqa: E402

SHA256 = "a" * 64


@pytest.mark.parametrize("kind,raw,expected", [
    ("domain", "Example-Bad.Test.", "example-bad.test"),
    ("domain", "bücher-ioc.example", "xn--bcher-ioc-q9a.example"),
    ("url", "HTTPS://Evil.Example:443/Login?token=secret#frag", "https://evil.example/Login"),
    ("url", "http://evil.example:8080", "http://evil.example:8080/"),
    ("hash", SHA256.upper(), SHA256),
    ("email", "Some.One@Mail.Example", "Some.One@mail.example"),
    ("ip", "::ffff:1.0.0.1", "1.0.0.1"),
    ("ip", "2606:4700:4700:0000:0000:0000:0000:1111", "2606:4700:4700::1111"),
])
def test_normalises(kind, raw, expected):
    assert normalize(kind, raw)[0] == expected


def test_url_query_is_dropped_and_flagged():
    value, meta = normalize("url", "https://x.example/a?session=abc")
    assert "session" not in value and meta["query_removed"] is True


def test_hash_algorithm_detected_and_checked():
    assert normalize("hash", "b" * 40)[1]["hash_algorithm"] == "sha1"
    with pytest.raises(InvalidIoc) as e:
        normalize("hash", "b" * 40, hash_algorithm="sha256")
    assert e.value.code == "hash_algorithm_mismatch"


@pytest.mark.parametrize("kind,raw,code", [
    ("ip", "10.1.2.3", "ip_not_public"),
    ("ip", "127.0.0.1", "ip_not_public"),
    ("ip", "169.254.169.254", "ip_not_public"),
    ("ip", "192.0.2.10", "ip_not_public"),
    ("ip", "not-an-ip", "invalid_ip"),
    ("url", "http://10.0.0.5/admin", "ip_not_public"),
    ("url", "ftp://x.example/", "invalid_url"),
    ("url", "https://user:pw@x.example/", "invalid_url"),
    ("domain", "localhost", "invalid_domain"),
    ("domain", "-bad.example", "invalid_domain"),
    ("hash", "xyz", "invalid_hash"),
    ("hash", "a" * 50, "invalid_hash"),
    ("email", "a@@b.example", "invalid_email"),
    ("email", "a..b@x.example", "invalid_email"),
    ("other", "x", "invalid_type"),
    ("domain", "   ", "invalid_value"),
])
def test_rejects(kind, raw, code):
    with pytest.raises(InvalidIoc) as e:
        normalize(kind, raw)
    assert e.value.code == code
