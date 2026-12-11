"""Runtime configuration, read once from the environment.

VERIFYDESK_MODE        sandbox (default) | production
DATABASE_URL           SQLAlchemy URL; default sqlite:///<repo>/data/verifydesk.db
                       PostgreSQL / Supabase: postgresql+psycopg://user:pass@host:5432/db
VERIFYDESK_REQUIRE_INDEPENDENT_VERIFIER   1 (default): the verifier must not be the initiator
VERIFYDESK_SESSION_HOURS                  session lifetime (default 8)
VERIFYDESK_BOOTSTRAP_ADMIN_EMAIL / _PASSWORD   first admin in production when no users exist
VERIFYDESK_AI_TRIAGE   1 to enable the optional AI briefing (also needs ANTHROPIC_API_KEY)
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    mode: str
    database_url: str
    require_independent_verifier: bool
    session_hours: int
    bootstrap_admin_email: str | None
    bootstrap_admin_password: str | None
    ai_triage: bool

    @property
    def sandbox(self) -> bool:
        return self.mode == "sandbox"


def load_settings() -> Settings:
    mode = os.environ.get("VERIFYDESK_MODE", "sandbox").strip().lower()
    if mode not in {"sandbox", "production"}:
        raise RuntimeError("VERIFYDESK_MODE must be 'sandbox' or 'production'.")
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        (ROOT / "data").mkdir(exist_ok=True)
        url = f"sqlite:///{ROOT / 'data' / 'verifydesk.db'}"
    if url.startswith("postgres://"):  # Supabase / Heroku style URLs
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return Settings(
        mode=mode,
        database_url=url,
        require_independent_verifier=_flag("VERIFYDESK_REQUIRE_INDEPENDENT_VERIFIER", True),
        session_hours=int(os.environ.get("VERIFYDESK_SESSION_HOURS", "8")),
        bootstrap_admin_email=os.environ.get("VERIFYDESK_BOOTSTRAP_ADMIN_EMAIL"),
        bootstrap_admin_password=os.environ.get("VERIFYDESK_BOOTSTRAP_ADMIN_PASSWORD"),
        ai_triage=_flag("VERIFYDESK_AI_TRIAGE", False),
    )
