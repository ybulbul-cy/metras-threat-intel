"""Shared by the end-to-end tests: one production build of the Next.js app in front of the running test stack."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
FRONT = ROOT / "frontend"
NODE_BIN = "/opt/node22/bin"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def web(st):
    node = shutil.which("node") or (str(Path(NODE_BIN, "node")) if Path(NODE_BIN, "node").exists() else None)
    if not (FRONT / "node_modules").exists() or not node:
        pytest.skip("frontend dependencies or Node.js are not installed")
    # minimal environment: the web server gets no credentials or settings meant for other programs
    env = {"PATH": f"{Path(node).parent}:/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "NEXT_TELEMETRY_DISABLED": "1",
           "METRAS_GATEWAY_URL": st.gateway, "METRAS_COOKIE_SECURE": "false", "NODE_ENV": "production"}
    build = subprocess.run(["npx", "next", "build"], cwd=FRONT, env=env, capture_output=True, text=True, timeout=600)
    assert build.returncode == 0, build.stdout[-3000:] + build.stderr[-3000:]
    port = _free_port()
    log = open(ROOT / "var" / "log" / "frontend.log", "w")
    proc = subprocess.Popen(["npx", "next", "start", "-H", "127.0.0.1", "-p", str(port)], cwd=FRONT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(base + "/login", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            pytest.fail("next start did not come up")
        yield base
    finally:
        proc.terminate()
        proc.wait(timeout=20)
        log.close()


