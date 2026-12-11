import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verifydesk.api import create_api  # noqa: E402
from verifydesk.config import Settings  # noqa: E402


def make_settings(tmp_path, **over):
    base = dict(mode="sandbox", database_url=f"sqlite:///{tmp_path / 'vd.db'}", require_independent_verifier=True,
                session_hours=8, bootstrap_admin_email=None, bootstrap_admin_password=None, ai_triage=False)
    base.update(over)
    return Settings(**base)


class Session:
    """A signed-in browser: its own cookie jar and CSRF header."""

    def __init__(self, api, key=None):
        self.c = TestClient(api)
        if key:
            r = self.c.post("/auth/demo", json={"key": key})
            assert r.status_code == 200, r.text
            self.user = r.json()["user"]

    def headers(self):
        return {"X-CSRF-Token": self.c.cookies.get("vd_csrf", "")}

    def get(self, path, **kw):
        return self.c.get(path, **kw)

    def post(self, path, json=None, csrf=True):
        return self.c.post(path, json=json or {}, headers=self.headers() if csrf else {})


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def api(settings):
    return create_api(settings)


@pytest.fixture
def as_user(api):
    return lambda key: Session(api, key)


def request_detail(sess, ref):
    r = sess.get(f"/requests/{ref}")
    assert r.status_code == 200, r.text
    return r.json()


def verify(sess, ref, note="Called the saved contact; digits confirmed by supplier."):
    d = request_detail(sess, ref)
    return sess.post(f"/requests/{ref}/verify", {"note": note, "version": d["version"], "used_saved_contact": True,
                                                  "confirmed_suffix": d["proposed_iban"][-4:]})


def approve(sess, ref, note="Reviewed callback evidence and the IBAN."):
    d = request_detail(sess, ref)
    return sess.post(f"/requests/{ref}/approve", {"note": note, "version": d["version"], "attest": True})
