"""NFR-06: evidence is scanned by clamd before it is stored; anything but a clean verdict keeps it out."""
from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services" / "compliance"), str(ROOT / "services" / "common")]

from compliance_svc.evidence import EvidenceError, Scanner  # noqa: E402

# The EICAR test string, built at run time so that no file in the repository or release trips a virus scanner.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-" + b"TEST-FILE!$H+H*"


class FakeClamd:
    """Speaks enough of the clamd protocol: zINSTREAM with length-prefixed chunks, and zVERSION."""

    def __init__(self, verdict=None, close_early=False):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.received = []
        self.verdict, self.close_early = verdict, close_early
        threading.Thread(target=self._serve, daemon=True).start()

    def _read(self, conn, n):
        buf = b""
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise ConnectionError
            buf += part
        return buf

    def _serve(self):
        while True:
            conn, _ = self.sock.accept()
            with conn:
                cmd = b""
                while not cmd.endswith(b"\0"):
                    cmd += conn.recv(1)
                if cmd == b"zVERSION\0":
                    conn.sendall(b"ClamAV 1.4.7/28203/Sun Dec  6 06:28:47 2026\0")
                    continue
                data = b""
                while True:
                    n = int.from_bytes(self._read(conn, 4), "big")
                    if n == 0:
                        break
                    data += self._read(conn, n)
                self.received.append(data)
                if self.close_early:
                    continue
                if self.verdict:
                    conn.sendall(self.verdict)
                elif EICAR in data:
                    conn.sendall(b"stream: Eicar-Test-Signature FOUND\0")
                else:
                    conn.sendall(b"stream: OK\0")

    def spec(self):
        return f"clamd://127.0.0.1:{self.port}"


def test_clean_file_returns_engine_version_and_whole_file_is_streamed():
    fake = FakeClamd()
    data = b"%PDF-1.7\n" + bytes(range(256)) * 1000       # > one 64 KiB chunk
    assert Scanner(fake.spec(), prod=True).scan(data).startswith("ClamAV 1.4.7/")
    assert fake.received == [data]


def test_detection_is_refused():
    fake = FakeClamd()
    with pytest.raises(EvidenceError) as exc:
        Scanner(fake.spec(), prod=True).scan(EICAR)
    assert (exc.value.status, exc.value.code) == (422, "malware_detected")


@pytest.mark.parametrize("verdict", [b"INSTREAM size limit exceeded. ERROR\0", b"stream: lstat() failed ERROR\0", b"\0"])
def test_scanner_errors_fail_closed(verdict):
    with pytest.raises(EvidenceError) as exc:
        Scanner(FakeClamd(verdict).spec(), prod=True).scan(b"hello")
    assert (exc.value.status, exc.value.code) == (503, "scanner_error")


def test_unreachable_or_silent_scanner_fails_closed():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(EvidenceError) as exc:
        Scanner(f"clamd://127.0.0.1:{port}", prod=True, timeout=2).scan(b"hello")
    assert (exc.value.status, exc.value.code) == (503, "scanner_unavailable")
    with pytest.raises(EvidenceError) as exc:
        Scanner(FakeClamd(close_early=True).spec(), prod=True).scan(b"hello")
    assert exc.value.code == "scanner_error"


def test_prod_refuses_scanning_off_or_unset_and_bad_specs():
    for spec in ("off", None, ""):
        with pytest.raises(ValueError):
            Scanner(spec, prod=True)
    for spec in ("clamd://", "http://scanner:3310", "clamd://scanner:3310/x", "clamd://a b:1"):
        with pytest.raises(ValueError):
            Scanner(spec, prod=False)
    assert Scanner(None, prod=False).enabled is False
    assert Scanner("off", prod=False).scan(EICAR) == "off"
