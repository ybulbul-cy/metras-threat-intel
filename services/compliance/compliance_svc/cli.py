"""Operator CLI for compliance.

  python -m compliance_svc.cli verify-catalogue --file framework.json   # check structure and content hash only

Importing and licence verification go through the audited admin API (POST /v1/admin/frameworks).
"""
from __future__ import annotations

import argparse
import json
import sys

from .catalogue import CatalogueError, validate


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="compliance_svc.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify-catalogue")
    v.add_argument("--file", required=True)
    v.add_argument("--prod", action="store_true", help="apply production rules (demo catalogues refused)")
    args = ap.parse_args(argv)
    body = json.loads(open(args.file, encoding="utf-8").read())
    try:
        out = validate(body, prod=args.prod)
    except CatalogueError as exc:
        print(json.dumps({"ok": False, "error": exc.code, "message": exc.message}))
        return 2
    print(json.dumps({"ok": True, "code": body.get("code"), "version": body.get("version"),
                      "controls": len(out["controls"]), "content_hash": out["content_hash"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
