#!/usr/bin/env python3
"""Test-only stand-in for clamd (NFR-06), used by the local test stack only; deployments run the real ClamAV.

Speaks the parts of the clamd protocol that the compliance Scanner uses: zINSTREAM with length-prefixed chunks,
zVERSION and zPING. It reports the EICAR test file as infected and everything else as clean. Writing "error"
to <state>/mode makes it answer every scan with an error, so tests can check that uploads fail closed.
"""
from __future__ import annotations

import socketserver
import sys
from pathlib import Path

# Built from parts so that this file itself never matches the EICAR signature.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-" + b"TEST-FILE!$H+H*"
MAX_STREAM = 12 * 1024 * 1024
STATE = Path(".")


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def _exact(self, n: int) -> bytes:
        data = self.rfile.read(n)
        if len(data) != n:
            raise ConnectionError("short read")
        return data

    def handle(self):
        cmd = b""
        while not cmd.endswith(b"\0"):
            ch = self.rfile.read(1)
            if not ch or len(cmd) > 32:
                return
            cmd += ch
        if cmd == b"zPING\0":
            self.wfile.write(b"PONG\0")
        elif cmd == b"zVERSION\0":
            self.wfile.write(b"ClamAV-fixture 0.0/0/test-only\0")
        elif cmd == b"zINSTREAM\0":
            data, total = b"", 0
            while True:
                n = int.from_bytes(self._exact(4), "big")
                if n == 0:
                    break
                total += n
                if total > MAX_STREAM:
                    self.wfile.write(b"INSTREAM size limit exceeded. ERROR\0")
                    return
                data += self._exact(n)
            mode = (STATE / "mode").read_text().strip() if (STATE / "mode").exists() else "ok"
            if mode == "error":
                self.wfile.write(b"stream: fixture forced failure ERROR\0")
            elif EICAR in data:
                self.wfile.write(b"stream: Eicar-Test-Signature FOUND\0")
            else:
                self.wfile.write(b"stream: OK\0")
        else:
            self.wfile.write(b"UNKNOWN COMMAND\0")


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    global STATE
    port, STATE = int(sys.argv[1]), Path(sys.argv[2])
    with Server(("127.0.0.1", port), Handler) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
