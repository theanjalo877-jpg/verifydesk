"""Relational schema and transaction helpers (SQLite locally, PostgreSQL in production)."""
from __future__ import annotations

from urllib.parse import quote
import re
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, CheckConstraint, Column, DateTime, ForeignKey, Integer, MetaData, String, Table, Text,
    create_engine, event, text,
)
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.pool import StaticPool

metadata = MetaData()


@event.listens_for(metadata, "after_create")
def protect_new_tables(metadata, connection, tables, **kwargs):
    # Supabase can expose public-schema tables via its Data API. Only the
    # server-side table owner should have access by default.
    if connection.dialect.name == "postgresql":
        for table in tables:
            connection.exec_driver_sql(f'ALTER TABLE "{table.name}" ENABLE ROW LEVEL SECURITY')




ROLES = ("admin", "maker", "checker")
STATUSES = ("Needs verification", "Awaiting approval", "Approved", "Rejected", "Frozen")
OPEN_STATUSES = ("Needs verification", "Awaiting approval")

users = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True),
    Column("email", String(254), nullable=False, unique=True),
    Column("name", String(120), nullable=False),
    Column("role", String(16), nullable=False),
    Column("password_hash", String(255), nullable=False),
    Column("active", Boolean, nullable=False, default=True),
    Column("demo_key", String(32), unique=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("role in ('admin','maker','checker')", name="ck_users_role"),
)

sessions = Table(
    "sessions", metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("user_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("csrf_hash", String(64), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
)

suppliers_master = Table(
    "suppliers_master", metadata,
    Column("id", Integer, primary_key=True),
    Column("code", String(32), nullable=False, unique=True),
    Column("name", String(160), nullable=False),
    Column("trn", String(15), nullable=False),
    Column("domain", String(253), nullable=False),
    Column("contact_name", String(120), nullable=False),
    Column("contact_phone", String(32), nullable=False),
    Column("contact_email", String(254), nullable=False),
    Column("iban", String(34), nullable=False),
    Column("bank_code", String(3), nullable=False),
    Column("bank_name", String(120)),
    Column("payment_hold", Boolean, nullable=False, default=False),
    Column("version", Integer, nullable=False, default=1),
    Column("verified_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

supplier_bank_history = Table(
    "supplier_bank_history", metadata,
    Column("id", Integer, primary_key=True),
    Column("supplier_id", Integer, ForeignKey("suppliers_master.id"), nullable=False),
    Column("iban", String(34), nullable=False),
    Column("bank_code", String(3), nullable=False),
    Column("effective_from", DateTime(timezone=True), nullable=False),
    Column("effective_to", DateTime(timezone=True)),
    Column("source", String(40), nullable=False),
    Column("request_id", Integer),
)

bank_change_requests = Table(
    "bank_change_requests", metadata,
    Column("id", Integer, primary_key=True),
    Column("ref", String(16), nullable=False, unique=True),
    Column("supplier_id", Integer, ForeignKey("suppliers_master.id"), nullable=False),
    Column("sender_email", String(254), nullable=False),
    Column("proposed_iban", String(34), nullable=False),
    Column("proposed_bank_code", String(3), nullable=False),
    Column("message", Text, nullable=False),
    Column("status", String(24), nullable=False),
    Column("frozen_from", String(24)),
    Column("initiated_by", Integer, ForeignKey("users.id"), nullable=False),
    Column("verifier_id", Integer, ForeignKey("users.id")),
    Column("approver_id", Integer, ForeignKey("users.id")),
    Column("risk_level", String(12), nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("triage_json", Text, nullable=False),
    Column("version", Integer, nullable=False, default=1),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

audit_events = Table(
    "audit_events", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=False),
    Column("occurred_at", String(40), nullable=False),
    Column("actor_id", Integer),
    Column("actor_name", String(120), nullable=False),
    Column("actor_role", String(16), nullable=False),
    Column("action", String(60), nullable=False),
    Column("entity_type", String(30), nullable=False),
    Column("entity_ref", String(40), nullable=False),
    Column("payload", Text, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("event_hash", String(64), nullable=False, unique=True),
)

settings_table = Table(
    "settings", metadata,
    Column("key", String(60), primary_key=True),
    Column("value", Text, nullable=False),
)

_APPEND_ONLY_SQLITE = [
    """CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END""",
]
_APPEND_ONLY_POSTGRES = [
    """CREATE OR REPLACE FUNCTION verifydesk_audit_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_events is append-only'; END; $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events",
    """CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
       FOR EACH ROW EXECUTE FUNCTION verifydesk_audit_append_only()""",
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False, "timeout": 30}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
        engine = create_engine(url, **kwargs)

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _):
            dbapi_conn.isolation_level = None  # let SQLAlchemy emit BEGIN itself
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            if url not in ("sqlite://", "sqlite:///:memory:"):
                cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

        @event.listens_for(engine, "begin")
        def _sqlite_begin(conn):
            # BEGIN IMMEDIATE takes the write lock up front, serialising writers so the
            # audit chain and optimistic version checks cannot interleave.
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        return engine
    # Split on the last authority separator so raw @, /, # and ? in a
    # password are encoded. Preserve already percent-encoded credentials.
    scheme, _, rest = url.partition("://")
    if scheme.startswith("postgres") and "@" in rest:
        credentials, host = rest.rsplit("@", 1)
        username, separator, password = credentials.partition(":")
        if separator:
            encoded = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", password)
            url = f"{scheme}://{username}:{quote(encoded, safe='%')}@{host}"
    parsed = make_url(url)
    if parsed.get_backend_name() in {"postgres", "postgresql"}:
        # SQLAlchemy 2.1 defaults to psycopg 3. Use the bundled driver even
        # for legacy URLs and avoid automatic prepared statements on port 6543.
        parsed = parsed.set(drivername="postgresql+psycopg2")
        host = parsed.query.get("host", parsed.host)
        if "sslmode" not in parsed.query and host and host not in ("localhost", "127.0.0.1", "::1") and not str(host).startswith("/"):
            parsed = parsed.update_query_dict({"sslmode": "require"})
        if "connect_timeout" not in parsed.query:
            parsed = parsed.update_query_dict({"connect_timeout": "8"})
    return create_engine(parsed, pool_pre_ping=True, hide_parameters=True)


def create_schema(engine: Engine) -> None:
    metadata.create_all(engine)
    statements = _APPEND_ONLY_POSTGRES if engine.dialect.name == "postgresql" else _APPEND_ONLY_SQLITE
    with engine.begin() as conn:
        for sql in statements:
            conn.exec_driver_sql(sql)


def drop_schema(engine: Engine) -> None:
    """Sandbox reset only: dropping tables is the one way to clear an append-only log."""
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS audit_events_no_update")
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS audit_events_no_delete")
    metadata.drop_all(engine)


@contextmanager
def write_transaction(engine: Engine):
    """A single atomic unit of work; on PostgreSQL also takes the audit-chain advisory lock."""
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(7713001)"))
        yield conn


def get_setting(conn: Connection, key: str, default: str = "") -> str:
    row = conn.execute(settings_table.select().where(settings_table.c.key == key)).first()
    return row.value if row else default


def set_setting(conn: Connection, key: str, value: str) -> None:
    if conn.execute(settings_table.select().where(settings_table.c.key == key)).first():
        conn.execute(settings_table.update().where(settings_table.c.key == key).values(value=value))
    else:
        conn.execute(settings_table.insert().values(key=key, value=value))
