"""Write or check the versioned OpenAPI contracts in contracts/openapi/.

The running services never serve their schema (openapi_url=None); the contract is generated from the same code and
committed, and `--check` fails when code and contract drift apart.

    python scripts/export_openapi.py          # regenerate
    python scripts/export_openapi.py --check  # exit 1 on drift
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stack  # noqa: E402

OUT = stack.ROOT / "contracts" / "openapi"
VERSION = "v1"
SNIPPET = """
import json, os, sys
mod, attr = sys.argv[1].split(":")
app = getattr(__import__(mod, fromlist=[attr]), attr)
spec = app.openapi()
spec["info"]["version"] = sys.argv[2]
with open(sys.argv[3], "w", encoding="utf-8") as fh:
    fh.write(json.dumps(spec, sort_keys=True, indent=2, ensure_ascii=False) + "\\n")
os._exit(0)  # skip interpreter shutdown: the import opened a DB pool we never use
"""


def export(name: str, cfg: dict) -> str:
    # fixed hash seed: FastAPI derives operation ids of multi-method routes from a set, whose order is randomized
    env = {**stack.service_env(cfg, name, "test"), "PYTHONHASHSEED": "0"}
    target = stack.SERVICES[name][1]
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "spec.json"
        r = subprocess.run([sys.executable, "-c", SNIPPET, target, f"1.0.0+{VERSION}", str(out)], env=env,
                           cwd=stack.ROOT, capture_output=True, text=True, timeout=120)
        if r.returncode != 0 or not out.exists():
            raise SystemExit(f"{name}: {r.stdout[-1000:]} {r.stderr[-2000:]}")
        return out.read_text(encoding="utf-8")


def main() -> int:
    check = "--check" in sys.argv
    cfg = stack.ensure_secrets()   # only the service settings are needed; a fresh checkout gets random ones
    OUT.mkdir(parents=True, exist_ok=True)
    drift = []
    for name in stack.SERVICES:
        spec = export(name, cfg)
        path = OUT / f"{name}.{VERSION}.json"
        if check:
            if not path.exists() or path.read_text() != spec:
                drift.append(path.name)
        else:
            path.write_text(spec)
    if drift:
        print("contract drift:", ", ".join(drift))
        return 1
    print("contracts", "match" if check else "written", "for", len(stack.SERVICES), "services")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
