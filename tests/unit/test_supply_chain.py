"""Supply chain: pinned dependencies, an up-to-date SBOM and a licence policy for shipped code."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SBOM = ROOT / "docs" / "supply-chain" / "sbom.cdx.json"
# Strong copyleft or source-available licences are not allowed in what the product ships.
FORBIDDEN = re.compile(r"\b(AGPL|GPL|SSPL|RSAL|BUSL|Commons-Clause)", re.I)


def test_sbom_matches_lock_files():
    r = subprocess.run([sys.executable, "scripts/sbom.py", "--check"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_runtime_component_has_a_licence_and_none_is_forbidden():
    bom = json.loads(SBOM.read_text())
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    runtime = [c for c in bom["components"] if c["scope"] == "required"]
    assert len(runtime) > 50
    bad = []
    for c in runtime:
        lic = json.dumps(c.get("licenses", []))
        assert c.get("licenses"), f"{c['name']} has no licence"
        # LGPL is weak copyleft and allowed for unmodified, dynamically used libraries.
        stripped = re.sub(r"LGPL[-\w.]*", "", lic)
        if FORBIDDEN.search(stripped):
            bad.append((c["name"], lic))
    assert bad == []


def test_python_runtime_is_fully_pinned():
    lines = [ln.strip() for ln in (ROOT / "requirements.lock").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert lines and all(re.fullmatch(r"[A-Za-z0-9_.\-]+==[^\s]+", ln) for ln in lines)


def test_npm_lock_has_integrity_for_every_registry_package():
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text())
    missing = [k for k, v in lock["packages"].items() if k and "resolved" in v and "integrity" not in v]
    assert missing == []


def test_images_are_not_source_available():
    compose = (ROOT / "infra" / "compose" / "compose.yaml").read_text()
    assert "valkey/valkey" in compose
    assert not re.search(r"image:\s*\S*redis[:@]", compose)
