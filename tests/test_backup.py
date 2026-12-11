"""Encrypted snapshots: round trip, wrong key, tamper, restore only into an empty DB."""
import pytest
from cryptography.fernet import Fernet

from verifydesk import audit, backup
from verifydesk.db import make_engine


def test_snapshot_round_trip_and_restore(api, tmp_path):
    key = Fernet.generate_key()
    path = backup.create(tmp_path / "backups", engine=api.state.engine, key=key, keep=3)
    raw = path.read_bytes()
    assert b"Cedar" not in raw and b"AE" not in raw[:200]  # encrypted at rest
    info = backup.verify(path, key=key)
    assert info["chain"]["valid"] and info["head_matches_record"] and "sessions" not in info["rows"]

    (tmp_path / "restore").mkdir(exist_ok=True)
    target = make_engine(f"sqlite:///{tmp_path / 'restore' / 'restored.db'}")
    backup.restore(path, engine=target, key=key)
    with target.connect() as conn, api.state.engine.connect() as src:
        assert audit.verify_chain(conn)["head"] == audit.verify_chain(src)["head"]
    with pytest.raises(backup.BackupError, match="non-empty"):
        backup.restore(path, engine=target, key=key)


def test_wrong_key_and_tamper_rejected(api, tmp_path):
    key = Fernet.generate_key()
    path = backup.create(tmp_path, engine=api.state.engine, key=key)
    with pytest.raises(backup.BackupError):
        backup.verify(path, key=Fernet.generate_key())
    blob = bytearray(path.read_bytes()); blob[60] ^= 1
    path.write_bytes(bytes(blob))
    with pytest.raises(backup.BackupError):
        backup.verify(path, key=key)


def test_retention(api, tmp_path):
    key = Fernet.generate_key()
    for _ in range(4):
        backup.create(tmp_path, engine=api.state.engine, key=key, keep=2)
    assert len(list(tmp_path.glob("*.vdsnap"))) == 2


def test_missing_key_is_clear_error(api, tmp_path, monkeypatch):
    monkeypatch.delenv("VERIFYDESK_BACKUP_KEY", raising=False)
    with pytest.raises(backup.BackupError, match="VERIFYDESK_BACKUP_KEY"):
        backup.create(tmp_path, engine=api.state.engine)
