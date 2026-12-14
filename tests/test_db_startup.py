import pytest
from sqlalchemy.exc import OperationalError

from conftest import Session, make_settings
from verifydesk.api import create_api
from verifydesk.config import load_settings
from verifydesk.db import make_engine
from verifydesk.seed import DEMO_USERS

UNREACHABLE = "postgresql://test:secret@127.0.0.1:1/db?connect_timeout=2"


def test_pooler_url(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://test:p%40ss@pool.example:6543/postgres")
    settings = load_settings()
    assert settings.database_url.startswith("postgresql://")
    engine = make_engine(settings.database_url)
    assert engine.driver == "psycopg2"
    assert engine.url.password == "p@ss"
    assert engine.url.port == 6543
    assert engine.url.query["sslmode"] == "require"
    assert engine.pool._pre_ping
    assert make_engine(settings.database_url + "?sslmode=verify-full").url.query["sslmode"] == "verify-full"
    assert "sslmode" not in make_engine(UNREACHABLE).url.query


def test_sandbox_fallback(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr("verifydesk.api.ROOT", tmp_path)
    settings = make_settings(tmp_path, database_url=UNREACHABLE)
    api = create_api(settings)
    assert "OperationalError" in caplog.text and "secret" not in caplog.text
    assert Session(api).get("/health").json()["database"] == "sqlite"
    for key, name, *_ in DEMO_USERS:
        session = Session(api, key)
        assert session.user["name"] == name
        assert session.post("/sandbox/demo-request").status_code == 201
    api.state.engine.dispose()
    assert Session(create_api(settings), "alex").get("/requests").status_code == 200


def test_production_connection_failure_is_fatal(tmp_path):
    with pytest.raises(OperationalError):
        create_api(make_settings(tmp_path, mode="production", database_url=UNREACHABLE))


@pytest.mark.parametrize("password", ["p@ss:/?#%", "p%40ss%3A%2F%3F%23%25"])
def test_password_round_trip(password):
    engine = make_engine(f"postgresql://user:{password}@pool.example:6543/postgres")
    assert engine.url.password == "p@ss:/?#%"
    assert engine.url.host == "pool.example"
