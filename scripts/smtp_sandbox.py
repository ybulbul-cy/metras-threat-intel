#!/usr/bin/env python3
"""Local SMTP sink for development and tests: stores each message as a 0600 .eml file. Never relays."""
from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

from aiosmtpd.controller import Controller


class Sink:
    def __init__(self, directory: Path):
        self.directory = directory

    async def handle_DATA(self, server, session, envelope):  # noqa: N802 (aiosmtpd hook name)
        name = self.directory / f"{time.time_ns()}-{uuid.uuid4().hex[:8]}.eml"
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(envelope.original_content or envelope.content)
        return "250 stored"


def main():
    port, directory = int(sys.argv[1]), Path(sys.argv[2])
    host = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"  # a container listens on its own network only
    cert, key = os.environ.get("MTR_SMTP_TLS_CERT"), os.environ.get("MTR_SMTP_TLS_KEY")
    if cert and key:
        import ssl

        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert, key)
        controller = Controller(Sink(directory), hostname=host, port=port, tls_context=tls, require_starttls=True)
    else:
        controller = Controller(Sink(directory), hostname=host, port=port)
    controller.start()
    try:
        while True:
            time.sleep(3600)
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
