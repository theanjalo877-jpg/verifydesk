"""Stress: concurrent approvals, concurrent intake and chain integrity under contention."""
import threading
from concurrent.futures import ThreadPoolExecutor

from conftest import Session, request_detail
from verifydesk import audit
from verifydesk.db import write_transaction
from verifydesk.seed import demo_iban


def test_concurrent_approvals_exactly_one_wins(api):
    sessions = [Session(api, k) for k in ("sam", "noor") for _ in range(4)]
    version = request_detail(sessions[0], "VR-1002")["version"]
    barrier = threading.Barrier(len(sessions))

    def go(s):
        barrier.wait()
        return s.post("/requests/VR-1002/approve", {"note": "Reviewed callback evidence.", "version": version, "attest": True}).status_code

    with ThreadPoolExecutor(len(sessions)) as pool:
        codes = list(pool.map(go, sessions))
    assert codes.count(200) == 1, codes
    assert set(codes) <= {200, 409}
    events = sessions[0].get("/requests/VR-1002").json()["events"]
    assert [e["action"] for e in events].count("request.approved") == 1
    assert sessions[0].get("/audit/verify").json()["valid"]


def test_concurrent_intake_unique_refs_and_valid_chain(api):
    makers = [Session(api, k) for k in ("lina", "alex") for _ in range(6)]
    barrier = threading.Barrier(len(makers))

    def go(i_s):
        i, s = i_s
        barrier.wait()
        return s.post("/requests", {"supplier_code": "SUP-002", "sender_email": "accounts@atlas-parts.ae",
                                    "proposed_iban": demo_iban("035", f"{7000000000 + i}"),
                                    "message": f"Please move our account, batch {i}."})

    with ThreadPoolExecutor(len(makers)) as pool:
        results = list(pool.map(go, enumerate(makers)))
    assert all(r.status_code == 201 for r in results), [r.text for r in results if r.status_code != 201]
    refs = [r.json()["ref"] for r in results]
    assert len(set(refs)) == len(refs)
    chain = makers[0].get("/audit/verify").json()
    assert chain["valid"], chain


def test_many_threads_appending_audit_events(api):
    eng = api.state.engine
    with eng.connect() as conn:
        start = audit.event_count(conn)

    def go(i):
        with write_transaction(eng) as conn:
            audit.append(conn, actor=None, action="stress.tick", entity_type="system", entity_ref=str(i), payload={"i": i})

    with ThreadPoolExecutor(16) as pool:
        list(pool.map(go, range(200)))
    with eng.connect() as conn:
        result = audit.verify_chain(conn)
    assert result["valid"] and result["events"] == start + 200


def test_verify_and_reject_race(api):
    alex, sam = Session(api, "alex"), Session(api, "sam")
    d = request_detail(alex, "VR-1003")
    barrier = threading.Barrier(2)

    def v():
        barrier.wait()
        return alex.post("/requests/VR-1003/verify", {"note": "Called the saved contact; ok.", "version": d["version"],
                                                       "used_saved_contact": True, "confirmed_suffix": d["proposed_iban"][-4:]}).status_code

    def r():
        barrier.wait()
        return sam.post("/requests/VR-1003/reject", {"note": "Rejecting while under review.", "version": d["version"]}).status_code

    with ThreadPoolExecutor(2) as pool:
        a, b = pool.submit(v), pool.submit(r)
        codes = sorted([a.result(), b.result()])
    assert codes == [200, 409], codes
