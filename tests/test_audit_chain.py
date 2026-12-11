"""Append-only enforcement and tamper detection on the SHA-256 hash chain."""
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from conftest import approve, verify
from verifydesk import audit


def test_chain_valid_after_seed(api):
    with api.state.engine.connect() as conn:
        result = audit.verify_chain(conn)
    assert result["valid"] and result["events"] > 5 and len(result["head"]) == 64


@pytest.mark.parametrize("sql", [
    "UPDATE audit_events SET actor_name = 'Mallory' WHERE seq = 3",
    "UPDATE audit_events SET payload = '{}' WHERE seq = 1",
    "DELETE FROM audit_events WHERE seq = 2",
    "DELETE FROM audit_events",
])
def test_database_refuses_update_and_delete(api, sql):
    with pytest.raises(DatabaseError):
        with api.state.engine.begin() as conn:
            conn.execute(text(sql))
    with api.state.engine.connect() as conn:
        assert audit.verify_chain(conn)["valid"]


def _bypass_triggers(conn):
    conn.execute(text("DROP TRIGGER IF EXISTS audit_events_no_update"))
    conn.execute(text("DROP TRIGGER IF EXISTS audit_events_no_delete"))


def test_tamper_with_payload_is_detected(api):
    """Even someone with raw DB access who drops the triggers is caught by the hashes."""
    eng = api.state.engine
    with eng.begin() as conn:
        names = [r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'"))]
        assert names, "append-only triggers should exist"
        for n in names:
            conn.execute(text(f'DROP TRIGGER "{n}"'))
        conn.execute(text("UPDATE audit_events SET payload = '{\"note\":\"forged\"}' WHERE seq = 4"))
    with eng.connect() as conn:
        r = audit.verify_chain(conn)
    assert not r["valid"] and r["broken_at"] == 4 and "hash" in r["reason"]


def test_deleted_event_is_detected(api):
    eng = api.state.engine
    with eng.begin() as conn:
        for (n,) in conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")).all():
            conn.execute(text(f'DROP TRIGGER "{n}"'))
        conn.execute(text("DELETE FROM audit_events WHERE seq = 3"))
    with eng.connect() as conn:
        r = audit.verify_chain(conn)
    assert not r["valid"] and r["broken_at"] == 4


def test_every_decision_is_chained(as_user):
    alex, sam = as_user("alex"), as_user("sam")
    verify(alex, "VR-1003"); approve(sam, "VR-1003")
    events = sam.get("/requests/VR-1003").json()["events"]
    assert [e["action"] for e in events] == ["request.created", "request.callback_verified", "request.approved"]
    for a, b in zip(events, events[1:]):
        assert b["seq"] > a["seq"]
    approved = events[-1]["payload"]
    assert approved["verifier_id"] == alex.user["id"] and approved["initiator_id"] != sam.user["id"]
    assert sam.get("/audit/verify").json()["valid"]


def test_raw_iban_not_stored_in_audit_payloads(as_user):
    sam = as_user("sam")
    ibans = {s["iban"] for s in sam.get("/suppliers").json()}
    blob = str(sam.get("/audit?limit=1000").json())
    assert not any(i in blob for i in ibans)
