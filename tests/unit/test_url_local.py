"""Offline unit tests for url_intel: PSL, IDNA, numeric IP forms, redaction, look-alike techniques."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services" / "common"), str(ROOT / "services" / "url_intel")]

from url_intel_svc import local, lookalike, psl  # noqa: E402

REFS = [{"official_domain": "alnoor-bank.example", "entity": "Al Noor Bank (fictitious)"},
        {"official_domain": "qudspay.test", "entity": "QudsPay (fictitious)"}]


@pytest.mark.parametrize("host,expected", [
    ("a.b.example.co.uk", "example.co.uk"), ("x.github.io", "x.github.io"), ("www.ck", "www.ck"),
    ("foo.bar.ck", "foo.bar.ck"), ("sub.domain.com.sa", "domain.com.sa"), ("a.example.gov.ps", "example.gov.ps"),
    ("a.b.c.kawasaki.jp", "b.c.kawasaki.jp"), ("city.kawasaki.jp", "city.kawasaki.jp"), ("bank.test", "bank.test"),
    ("co.uk", None), ("deep.a.s3.amazonaws.com", "a.s3.amazonaws.com")])
def test_registrable_domain_from_pinned_psl(host, expected):
    assert psl.load().registrable(host) == expected


def test_psl_hash_is_checked(tmp_path, monkeypatch):
    bad = tmp_path / "psl.dat"
    bad.write_text("com\n")
    monkeypatch.setattr(psl, "PSL_PATH", bad)
    psl.load.cache_clear()
    with pytest.raises(psl.PslError):
        psl.load()
    monkeypatch.undo()
    psl.load.cache_clear()
    assert psl.load().version.startswith("2025-")


@pytest.mark.parametrize("url", ["http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", "http://127.1/",
                                 "https://[::ffff:127.0.0.1]/", "http://169.254.169.254/latest/", "http://10.1.2.3/",
                                 "https://localhost/", "https://printer.local/", "https://intranet/",
                                 "http://[fe80::1]/", "http://0.0.0.0/"])
def test_local_and_private_targets_block_network(url):
    p = local.parse(url)
    assert p.network_allowed is False
    assert "private_or_local_address" in [s["code"] for s in p.signals]


@pytest.mark.parametrize("url,code", [("ftp://x.example/", "invalid_url"), ("https://u:p@x.example/", "invalid_url"),
                                      ("https://x.example/" + "a" * 2100, "invalid_url"),
                                      ("https://x .example/", "invalid_url"), ("javascript:alert(1)", "invalid_url")])
def test_rejected_urls(url, code):
    with pytest.raises(local.UrlRejected) as exc:
        local.parse(url)
    assert exc.value.code == code


def test_query_tokens_and_emails_are_redacted():
    p = local.parse("https://Pay.Example/reset/AbCd1234EfGh5678IjKl/u/someone@mail.example?token=s3cr3t&next=/home#frag")
    assert p.display_url == "https://pay.example/reset/REDACTED/u/REDACTED?token=REDACTED&next=REDACTED"
    assert "s3cr3t" not in p.display_url and "frag" not in p.display_url


def test_idn_host_kept_in_both_forms():
    p = local.parse("https://аlnoor-bank.example/")  # first letter is Cyrillic
    assert p.host_ascii.startswith("xn--") and p.host_unicode == "аlnoor-bank.example"
    assert "idn_mixed_script" in [s["code"] for s in p.signals]


@pytest.mark.parametrize("host,technique", [
    ("аlnoor-bank.example", "homoglyph"), ("alnoor-bamk.example", "typosquat"), ("alnoorbank.example", "typosquat"),
    ("alnoor-bank-secure.example", "combosquat"), ("alnoor-bank.example.evil.test", "brand_in_subdomain"),
    ("alnoor-bank.test", "tld_swap"), ("qvdspay.test", "typosquat"), ("qudspay.test", None),
    ("unrelated.example", "none")])
def test_lookalike_techniques(host, technique):
    import idna
    ha = idna.encode(host, uts46=True).decode()
    reg = psl.load().registrable(ha)
    res = lookalike.compare(idna.decode(ha), reg, idna.decode(reg), REFS)
    if technique is None:
        assert res["official"]["official_domain"] == "qudspay.test"
    elif technique == "none":
        assert res["matches"] == [] and res["official"] is None
    else:
        assert res["matches"][0].technique == technique


def test_arabic_letter_variants_share_a_skeleton():
    assert lookalike.skeleton("مصرف-الهدى") == lookalike.skeleton("مصرف-الهدي")
    assert lookalike.skeleton("بنك-القدس") == lookalike.skeleton("بنک-القدس")
