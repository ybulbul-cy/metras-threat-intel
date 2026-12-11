"""NFR-12 / TC-20: encrypted backup, restore into a separate cluster, and tamper resistance."""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import backup  # noqa: E402
from conftest import idem  # noqa: E402


@pytest.fixture(scope="module")
def made(st):
    # A row written through the API must survive the round trip.
    owner = st.new_user()
    r = owner["api"].post("/v1/analyze/text", {"text": "تحقق من حسابك الآن " + secrets.token_hex(4),
                                                "context": "sms"}, headers=idem())
    assert r.status_code in (200, 201, 202), r.text
    path = backup.backup()
    yield path
    path.unlink(missing_ok=True)


def test_backup_file_is_private_and_sealed(made):
    assert (made.stat().st_mode & 0o777) == 0o600
    assert (backup.KEY_FILE.stat().st_mode & 0o777) == 0o600
    raw = made.read_bytes()
    assert raw.startswith(backup.MAGIC)
    # No plain dump header or manifest text inside the sealed file.
    assert b"PGDMP" not in raw and b"manifest.json" not in raw and b"sha256" not in raw


def test_key_and_backups_are_not_tracked():
    tracked = subprocess.run(["git", "ls-files", "var"], cwd=ROOT, capture_output=True, text=True).stdout
    assert tracked.strip() == ""


def test_restore_drill_into_separate_cluster(made):
    res = backup.drill(made, report=False)
    assert res["tables"] > 40 and res["rows"] > 0
    assert res["tables_mismatched"] == [] and res["tables_missing"] == [] and res["tables_extra"] == []
    assert res["schema_owners_restored"] is True
    assert res["evidence_verified"] is True
    assert res["invalid_indexes_after_reindex"] == 0
    assert res["verdict"] == {"data_consistent": True, "rto_le_4h": True}


def _copy(made: Path, tmp_path: Path) -> Path:
    dst = tmp_path / "copy.mtrbak"
    shutil.copyfile(made, dst)
    return dst


def test_flipped_byte_is_rejected(made, tmp_path):
    p = _copy(made, tmp_path)
    data = bytearray(p.read_bytes())
    data[len(data) // 2] ^= 0x01
    p.write_bytes(bytes(data))
    with pytest.raises(InvalidTag):
        backup.unseal(p, tmp_path / "out", backup.load_key())


def test_truncation_at_a_chunk_boundary_is_rejected(made, tmp_path):
    p = _copy(made, tmp_path)
    raw = p.read_bytes()
    first = int.from_bytes(raw[16:20], "big")
    cut = 16 + 4 + first
    if cut >= len(raw):
        pytest.skip("backup fits in one chunk")
    p.write_bytes(raw[:cut])
    with pytest.raises(InvalidTag):
        backup.unseal(p, tmp_path / "out", backup.load_key())


def test_appended_data_is_rejected(made, tmp_path):
    p = _copy(made, tmp_path)
    with p.open("ab") as fh:
        fh.write(os.urandom(64))
    with pytest.raises((InvalidTag, ValueError)):
        backup.unseal(p, tmp_path / "out", backup.load_key())


def test_wrong_key_is_rejected(made, tmp_path):
    with pytest.raises(InvalidTag):
        backup.unseal(made, tmp_path / "out", secrets.token_bytes(32))


def test_loose_key_permissions_refused(tmp_path, monkeypatch):
    k = tmp_path / "k"
    k.write_bytes(secrets.token_bytes(32))
    os.chmod(k, 0o644)
    monkeypatch.setattr(backup, "KEY_FILE", k)
    with pytest.raises(SystemExit):
        backup.load_key()
