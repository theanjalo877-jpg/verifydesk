"""Encrypted database snapshots.

A snapshot is a portable, dialect-neutral JSON dump of every VerifyDesk table,
encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using a key held outside the
database. Each snapshot records the audit-chain head at the time it was taken,
and ``verify`` re-checks the whole chain inside the decrypted snapshot.

    python -m verifydesk.backup keygen                  # once; store the key in a secret manager
    python -m verifydesk.backup create --dir backups --keep 30
    python -m verifydesk.backup verify backups/verifydesk-20261211T020000Z.vdsnap
    python -m verifydesk.backup restore backups/<file>  # only into an empty database

Schedule ``create`` daily (cron, systemd timer or the hosting platform's
scheduler) with VERIFYDESK_BACKUP_KEY and DATABASE_URL set, and copy the
snapshot directory to separate storage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import DateTime, func, select

from . import __version__
from .audit import GENESIS, compute_hash
from .config import load_settings
from .db import create_schema, make_engine, metadata

FORMAT = "verifydesk-snapshot/1"
KEY_ENV = "VERIFYDESK_BACKUP_KEY"


class BackupError(Exception):
    pass


def _fernet(key: str | bytes | None = None):
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:  # pragma: no cover - dependency is pinned in requirements.txt
        raise BackupError("The 'cryptography' package is required for snapshots.") from exc
    key = key or os.environ.get(KEY_ENV)
    if not key:
        raise BackupError(f"Set {KEY_ENV} (generate one with: python -m verifydesk.backup keygen).")
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except ValueError as exc:
        raise BackupError(f"{KEY_ENV} is not a valid Fernet key.") from exc


def generate_key() -> str:
    from cryptography.fernet import Fernet
    return Fernet.generate_key().decode()


def _encode(value):
    return value.isoformat() if isinstance(value, datetime) else value


def verify_events(events: list[dict]) -> dict:
    """Re-check the hash chain over plain event dicts (same rules as audit.verify_chain)."""
    prev = GENESIS
    for i, ev in enumerate(sorted(events, key=lambda e: e["seq"]), start=1):
        payload = json.loads(ev["payload"]) if isinstance(ev["payload"], str) else ev["payload"]
        body = {k: ev[k] for k in ("seq", "occurred_at", "actor_id", "actor_name", "actor_role", "action",
                                   "entity_type", "entity_ref")}
        body["payload"] = payload
        if ev["seq"] != i:
            return {"valid": False, "events": i, "broken_at": ev["seq"], "reason": "Sequence gap or reorder."}
        if ev["prev_hash"] != prev:
            return {"valid": False, "events": i, "broken_at": ev["seq"], "reason": "prev_hash does not link."}
        if compute_hash(prev, body) != ev["event_hash"]:
            return {"valid": False, "events": i, "broken_at": ev["seq"], "reason": "Event content does not match its hash."}
        prev = ev["event_hash"]
    return {"valid": True, "events": len(events), "head": prev, "broken_at": None, "reason": None}


def snapshot(engine) -> dict:
    tables = {}
    with engine.connect() as conn:
        for table in metadata.sorted_tables:
            if table.name == "sessions":  # live session tokens are never written to backups
                continue
            rows = conn.execute(select(table)).mappings().all()
            tables[table.name] = [{k: _encode(v) for k, v in r.items()} for r in rows]
    chain = verify_events(tables.get("audit_events", []))
    return {"format": FORMAT, "app_version": __version__, "dialect": engine.dialect.name,
            "taken_at": datetime.now(timezone.utc).isoformat(), "chain": chain, "tables": tables}


def encrypt(data: dict, key=None) -> bytes:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return _fernet(key).encrypt(raw)


def decrypt(blob: bytes, key=None) -> dict:
    from cryptography.fernet import InvalidToken
    try:
        data = json.loads(_fernet(key).decrypt(blob))
    except InvalidToken as exc:
        raise BackupError("Snapshot cannot be decrypted: wrong key, or the file was altered.") from exc
    if data.get("format") != FORMAT:
        raise BackupError("Not a VerifyDesk snapshot.")
    return data


def create(directory: Path, engine=None, key=None, keep: int | None = None) -> Path:
    engine = engine or make_engine(load_settings().database_url)
    data = snapshot(engine)
    if not data["chain"]["valid"]:
        # Still write it (it is evidence), but make the failure loud.
        print(f"WARNING: audit chain broken at event {data['chain']['broken_at']}", file=sys.stderr)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = directory / f"verifydesk-{stamp}.vdsnap"
    blob = encrypt(data, key)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(blob)
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    path.with_suffix(".sha256").write_text(f"{hashlib.sha256(blob).hexdigest()}  {path.name}\n")
    if keep:
        for old in sorted(directory.glob("verifydesk-*.vdsnap"))[:-keep]:
            old.unlink()
            old.with_suffix(".sha256").unlink(missing_ok=True)
    return path


def verify(path: Path, key=None) -> dict:
    data = decrypt(path.read_bytes(), key)
    chain = verify_events(data["tables"].get("audit_events", []))
    recorded = data.get("chain", {}).get("head")
    return {"file": str(path), "taken_at": data["taken_at"], "chain": chain,
            "head_matches_record": chain.get("head") == recorded,
            "rows": {name: len(rows) for name, rows in data["tables"].items()}}


def restore(path: Path, engine=None, key=None) -> dict:
    data = decrypt(path.read_bytes(), key)
    chain = verify_events(data["tables"].get("audit_events", []))
    if not chain["valid"]:
        raise BackupError(f"Refusing to restore: audit chain in snapshot is broken at {chain['broken_at']}.")
    engine = engine or make_engine(load_settings().database_url)
    create_schema(engine)
    with engine.begin() as conn:
        for table in metadata.sorted_tables:
            if conn.execute(select(func.count()).select_from(table)).scalar_one():
                raise BackupError(f"Refusing to restore into a non-empty database (table {table.name}).")
        for table in metadata.sorted_tables:
            rows = data["tables"].get(table.name, [])
            dt_cols = [c.name for c in table.columns if isinstance(c.type, DateTime)]
            for r in rows:
                for c in dt_cols:
                    if r.get(c):
                        r[c] = datetime.fromisoformat(r[c])
            if rows:
                conn.execute(table.insert(), rows)
    if engine.dialect.name == "postgresql":  # keep SERIAL sequences ahead of restored ids
        with engine.begin() as conn:
            for table in metadata.sorted_tables:
                if "id" in table.c:
                    conn.exec_driver_sql(
                        f"SELECT setval(pg_get_serial_sequence('{table.name}', 'id'), "
                        f"COALESCE((SELECT MAX(id) FROM {table.name}), 1))")
    return {"restored_from": str(path), "chain": chain}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifydesk.backup", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="print a new encryption key")
    c = sub.add_parser("create", help="write an encrypted snapshot")
    c.add_argument("--dir", default="backups")
    c.add_argument("--keep", type=int, default=30, help="snapshots to retain (default 30)")
    for name in ("verify", "restore"):
        p = sub.add_parser(name)
        p.add_argument("file")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "keygen":
            print(generate_key())
        elif args.cmd == "create":
            print(create(Path(args.dir), keep=args.keep))
        elif args.cmd == "verify":
            result = verify(Path(args.file))
            print(json.dumps(result, indent=2))
            return 0 if result["chain"]["valid"] and result["head_matches_record"] else 2
        elif args.cmd == "restore":
            print(json.dumps(restore(Path(args.file)), indent=2))
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
