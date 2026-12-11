"""NFR-15 (no demo data in prod) and FR-20 catalogue rules, checked on the validator the import endpoint and CLI use."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services" / "compliance"), str(ROOT / "services" / "common")]

from compliance_svc import catalogue  # noqa: E402


def demo() -> dict:
    body = catalogue.demo_payload()
    body["content_hash"] = catalogue.content_hash(body["controls"])
    return body


def code_of(body: dict, *, prod: bool) -> str | None:
    try:
        catalogue.validate(body, prod=prod)
    except catalogue.CatalogueError as e:
        return e.code
    return None


def test_demo_catalogue_loads_in_test_mode_and_is_refused_in_prod():
    body = demo()
    assert body["is_demo"] is True
    assert code_of(body, prod=False) is None
    assert code_of(body, prod=True) == "demo_refused_in_prod"


def test_production_service_and_cli_pass_the_prod_flag():
    main = (ROOT / "services/compliance/compliance_svc/main.py").read_text(encoding="utf-8")
    assert "validate(body.model_dump(), prod=rt.settings.is_prod)" in main
    assert "--prod" in (ROOT / "services/compliance/compliance_svc/cli.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("change,expected", [
    (lambda b: b["controls"][0].update(question_en=b["controls"][0]["question_en"] + " altered"), "content_hash_mismatch"),
    (lambda b: b.update(is_demo=False, source_url=None), "source_required"),
    (lambda b: b.update(published_at="2999-01-01"), "invalid_published_at"),
    (lambda b: b["controls"].append(copy.deepcopy(b["controls"][0])), "duplicate_control"),
])
def test_tampered_or_incomplete_catalogues_are_refused(change, expected):
    body = demo()
    change(body)
    if expected == "duplicate_control":
        body["content_hash"] = catalogue.content_hash(body["controls"])
    assert code_of(body, prod=False) == expected
