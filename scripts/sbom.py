#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM for METRAS to docs/supply-chain/sbom.cdx.json.

Python components come from requirements.lock (runtime) and requirements-dev.lock, with licence
metadata read from the installed distributions in .venv. JavaScript components come from
frontend/package-lock.json, including the integrity hash npm recorded. Run with --check to fail
when the committed SBOM no longer matches the lock files.
"""
from __future__ import annotations

import base64
import json
import re
import sys
import uuid
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "supply-chain" / "sbom.cdx.json"


def pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.fullmatch(r"([A-Za-z0-9_.\-]+)==([^\s;]+)", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def py_licence(name: str) -> str | None:
    try:
        md = metadata.metadata(name)
    except metadata.PackageNotFoundError:
        return None
    expr = md.get("License-Expression")
    if expr:
        return expr.strip()
    classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or [] if c.startswith("License ::")]
    if classifiers:
        return " / ".join(sorted(set(classifiers)))
    lic = (md.get("License") or "").strip()
    return lic.splitlines()[0][:80] if lic and lic.upper() != "UNKNOWN" else None


def licence_field(text: str | None) -> list:
    if not text:
        return []
    if re.fullmatch(r"[A-Za-z0-9.\-+]+( (AND|OR|WITH) [A-Za-z0-9.\-+]+)*", text) and " " in text:
        return [{"expression": text}]
    if re.fullmatch(r"[A-Za-z0-9.\-+]+", text):
        return [{"license": {"id": text}}]
    return [{"license": {"name": text}}]


def python_components() -> list[dict]:
    runtime = pins(ROOT / "requirements.lock")
    dev = pins(ROOT / "requirements-dev.lock")
    comps = []
    for name, ver in sorted({**dev, **runtime}.items(), key=lambda kv: kv[0].lower()):
        norm = re.sub(r"[-_.]+", "-", name).lower()
        c = {"type": "library", "bom-ref": f"pkg:pypi/{norm}@{ver}", "name": name, "version": ver,
             "purl": f"pkg:pypi/{norm}@{ver}", "scope": "required" if name in runtime else "excluded"}
        lic = licence_field(py_licence(name))
        if lic:
            c["licenses"] = lic
        comps.append(c)
    return comps


SRI = {"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}


def npm_components() -> list[dict]:
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text())
    comps = []
    for path, p in sorted(lock["packages"].items()):
        if not path or "version" not in p:
            continue
        name = p.get("name") or path.split("node_modules/")[-1]
        ver = p["version"]
        purl_name = name.replace("@", "%40", 1) if name.startswith("@") else name
        c = {"type": "library", "bom-ref": f"pkg:npm/{purl_name}@{ver}#{path}", "name": name, "version": ver,
             "purl": f"pkg:npm/{purl_name}@{ver}", "scope": "excluded" if p.get("dev") else "required"}
        lic = licence_field(p.get("license"))
        if lic:
            c["licenses"] = lic
        integ = p.get("integrity", "")
        if "-" in integ:
            alg, b64 = integ.split("-", 1)
            if alg in SRI:
                c["hashes"] = [{"alg": SRI[alg], "content": base64.b64decode(b64).hex()}]
        comps.append(c)
    return comps


def build() -> dict:
    version = "1.0.0"
    comps = python_components() + npm_components()
    # The serial number is derived from the content so --check is stable across runs.
    digest = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(comps, sort_keys=True))
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{digest}", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": "metras", "name": "metras",
                                       "version": version},
                         "tools": {"components": [{"type": "application", "name": "scripts/sbom.py"}]}},
            "components": comps}


def main() -> int:
    bom = build()
    text = json.dumps(bom, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("SBOM is out of date; run scripts/sbom.py")
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    req = [c for c in bom["components"] if c["scope"] == "required"]
    nolic = [c["name"] for c in req if "licenses" not in c]
    print(json.dumps({"components": len(bom["components"]), "runtime": len(req),
                      "runtime_without_licence": nolic}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
