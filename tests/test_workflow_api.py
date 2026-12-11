"""End-to-end API rules: auth, CSRF, maker-checker (403), freeze (423), conflicts (409), rollback, exports."""
from sqlalchemy import select, update

from conftest import Session, approve, make_settings, request_detail, verify
from verifydesk.api import create_api
from verifydesk.db import suppliers_master, users
from verifydesk.seed import demo_iban


def test_unauthenticated_requests_are_refused(api):
    anon = Session(api)
    for path in ("/requests", "/suppliers", "/audit", "/export/json", "/admin/users"):
        assert anon.get(path).status_code == 401
    assert anon.post("/requests/VR-1002/approve", {"attest": True}).status_code == 401


def test_csrf_header_required_for_writes(as_user):
    sam = as_user("sam")
    d = request_detail(sam, "VR-1002")
    body = {"note": "Reviewed callback evidence.", "version": d["version"], "attest": True}
    assert sam.post("/requests/VR-1002/approve", body, csrf=False).status_code == 403
    r = sam.c.post("/requests/VR-1002/approve", json=body, headers={"X-CSRF-Token": "forged"})
    assert r.status_code == 403
    assert request_detail(sam, "VR-1002")["status"] == "Awaiting approval"


def test_session_cookie_flags(api):
    r = Session(api).c.post("/auth/demo", json={"key": "sam"})
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("vd_session="))
    assert "HttpOnly" in session and "SameSite=strict" in session.replace("Strict", "strict")


def test_password_login_and_throttle(api):
    c = Session(api)
    for _ in range(5):
        assert c.c.post("/auth/login", json={"email": "sam.approver@verifydesk.example", "password": "wrong"}).status_code == 401
    assert c.c.post("/auth/login", json={"email": "sam.approver@verifydesk.example", "password": "wrong"}).status_code == 429


def test_full_happy_path_updates_master_and_history(as_user):
    alex, sam = as_user("alex"), as_user("sam")
    before = next(s for s in sam.get("/suppliers").json() if s["code"] == "SUP-002")
    assert verify(alex, "VR-1003").status_code == 200
    r = approve(sam, "VR-1003")
    assert r.status_code == 200, r.text
    after = next(s for s in sam.get("/suppliers").json() if s["code"] == "SUP-002")
    assert after["iban"] == request_detail(sam, "VR-1003")["proposed_iban"] != before["iban"]
    hist = sam.get("/suppliers/SUP-002/history").json()
    assert hist[-1]["source"] == "approved_change" and hist[-2]["to"] is not None


def test_maker_cannot_approve(as_user):
    assert approve(as_user("alex"), "VR-1002").status_code == 403
    assert approve(as_user("lina"), "VR-1002").status_code == 403


def test_admin_cannot_approve(as_user):
    assert approve(as_user("priya"), "VR-1002").status_code == 403


def test_checker_cannot_log_or_verify(as_user):
    sam = as_user("sam")
    r = sam.post("/requests", {"supplier_code": "SUP-002", "sender_email": "a@atlas-parts.ae",
                               "proposed_iban": demo_iban("035", "9999999999"), "message": "Please update our account."})
    assert r.status_code == 403
    assert verify(sam, "VR-1003").status_code == 403


def test_initiator_cannot_verify_own_request(as_user):
    r = verify(as_user("lina"), "VR-1003")
    assert r.status_code == 403


def _promote(api, email, role="checker"):
    with api.state.engine.begin() as conn:
        conn.execute(update(users).where(users.c.email == email).values(role=role))


def test_verifier_promoted_to_checker_still_cannot_approve(api, as_user):
    """Segregation of duties survives role changes: whoever verified can never approve."""
    _promote(api, "alex.verifier@verifydesk.example")  # alex verified VR-1002 in the seed
    r = approve(as_user("alex"), "VR-1002")
    assert r.status_code == 403 and "Maker-checker violation" in r.json()["detail"]


def test_initiator_promoted_to_checker_still_cannot_approve(api, as_user):
    _promote(api, "lina.intake@verifydesk.example")  # lina initiated VR-1002
    r = approve(as_user("lina"), "VR-1002")
    assert r.status_code == 403 and "Maker-checker violation" in r.json()["detail"]


def test_callback_requires_matching_digits_and_saved_contact(as_user):
    alex = as_user("alex")
    d = request_detail(alex, "VR-1003")
    base = {"note": "Called the saved contact.", "version": d["version"], "used_saved_contact": True}
    assert alex.post("/requests/VR-1003/verify", {**base, "confirmed_suffix": "0000"}).status_code == 422
    assert alex.post("/requests/VR-1003/verify", {**base, "used_saved_contact": False,
                                                  "confirmed_suffix": d["proposed_iban"][-4:]}).status_code == 422
    assert request_detail(alex, "VR-1003")["status"] == "Needs verification"


def test_cannot_approve_unverified_request(as_user):
    assert approve(as_user("sam"), "VR-1003").status_code == 409


def test_invalid_iban_checksum_rejected_at_intake(as_user):
    lina = as_user("lina")
    bad = demo_iban("033", "1234567890")
    bad = bad[:-1] + str((int(bad[-1]) + 1) % 10)
    r = lina.post("/requests", {"supplier_code": "SUP-002", "sender_email": "a@atlas-parts.ae",
                                "proposed_iban": bad, "message": "Please update our account details."})
    assert r.status_code == 422 and "MOD-97" in r.json()["detail"]


def test_duplicate_iban_scored_and_blocked_at_approval(as_user):
    lina, alex, sam = as_user("lina"), as_user("alex"), as_user("sam")
    vr1001 = request_detail(sam, "VR-1001")  # Dune asking for Cedar's IBAN
    assert any(s["code"] == "duplicate_iban" for s in vr1001["triage"]["signals"])
    assert verify(alex, "VR-1001").status_code == 200
    r = approve(sam, "VR-1001")
    assert r.status_code == 409 and "another supplier" in r.json()["detail"]


def test_stale_version_is_conflict(as_user):
    alex = as_user("alex")
    d = request_detail(alex, "VR-1003")
    body = {"note": "Called the saved contact; digits ok.", "version": d["version"] - 1 if d["version"] > 1 else 999,
            "used_saved_contact": True, "confirmed_suffix": d["proposed_iban"][-4:]}
    assert alex.post("/requests/VR-1003/verify", body).status_code == 409


def test_kill_switch_freezes_and_restores(as_user):
    priya, sam, lina = as_user("priya"), as_user("sam"), as_user("lina")
    assert as_user("alex").post("/admin/freeze", {"note": "Not an admin."}).status_code == 403
    r = priya.post("/admin/freeze", {"note": "Suspected mailbox compromise."})
    assert r.status_code == 200 and "VR-1002" in r.json()["frozen"]
    assert request_detail(sam, "VR-1002")["status"] == "Frozen"
    assert approve(sam, "VR-1002").status_code == 423
    r = lina.post("/requests", {"supplier_code": "SUP-002", "sender_email": "a@atlas-parts.ae",
                                "proposed_iban": demo_iban("035", "9999999999"), "message": "Please update our account."})
    assert r.status_code == 423
    assert priya.post("/admin/unfreeze", {"note": "Investigation closed."}).status_code == 200
    assert request_detail(sam, "VR-1002")["status"] == "Awaiting approval"
    assert approve(sam, "VR-1002").status_code == 200


def test_payment_hold_blocks_approval(as_user):
    priya, sam = as_user("priya"), as_user("sam")
    assert priya.post("/suppliers/SUP-003/hold", {"hold": True, "note": "Supplier reported phishing."}).status_code == 200
    assert approve(sam, "VR-1002").status_code == 423


def test_rollback_restores_last_verified_iban(as_user):
    alex, sam, priya = as_user("alex"), as_user("sam"), as_user("priya")
    original = next(s for s in sam.get("/suppliers").json() if s["code"] == "SUP-002")["iban"]
    verify(alex, "VR-1003"); assert approve(sam, "VR-1003").status_code == 200
    assert as_user("lina").post("/suppliers/SUP-002/rollback", {"note": "x" * 20}).status_code == 403
    r = priya.post("/suppliers/SUP-002/rollback", {"note": "Supplier denies sending this change."})
    assert r.status_code == 200, r.text
    s = next(s for s in sam.get("/suppliers").json() if s["code"] == "SUP-002")
    assert s["iban"] == original and s["payment_hold"] is True


def test_csv_import_validates_rows(as_user):
    priya = as_user("priya")
    csv = ("code,name,trn,domain,contact_name,contact_phone,contact_email,iban\n"
           f"SUP-010,Oasis Print House LLC,100900112200003,oasisprint.ae,Hana Saeed,+971 4 555 0110,hana@oasisprint.ae,{demo_iban('026', '1015333439')}\n"
           f"SUP-011,Bad Checksum LLC,100900112200003,bad.ae,A B,+971 4 555 0111,a@bad.ae,AE000260001015333439201\n"
           f"SUP-012,Bad TRN LLC,200900112200003,badtrn.ae,A B,+971 4 555 0112,a@badtrn.ae,{demo_iban('026', '1015333440')}\n")
    r = priya.post("/suppliers/import", {"csv": csv}).json()
    assert r["added"] == ["SUP-010"] and len(r["errors"]) == 2
    assert as_user("lina").post("/suppliers/import", {"csv": csv}).status_code == 403


def test_exports_and_chain(as_user):
    sam = as_user("sam")
    assert sam.get("/audit/verify").json()["valid"] is True
    j = sam.get("/export/json")
    assert j.status_code == 200 and j.json()["chain_verification"]["valid"] is True and len(j.json()["bundle_sha256"]) == 64
    p = sam.get("/export/pdf")
    assert p.status_code == 200 and p.content.startswith(b"%PDF")
    actions = [e["action"] for e in sam.get("/audit?limit=5").json()]
    assert "export.pdf" in actions and "export.json" in actions
    assert sam.get("/audit/verify").json()["valid"] is True


def test_production_mode_has_no_demo_logins_or_reset(tmp_path):
    api = create_api(make_settings(tmp_path, mode="production", bootstrap_admin_email="admin@corp.ae",
                                   bootstrap_admin_password="Str0ng-Passphrase!"))
    c = Session(api)
    assert c.get("/config").json()["demo_users"] == []
    assert c.c.post("/auth/demo", json={"key": "sam"}).status_code == 404
    r = c.c.post("/auth/login", json={"email": "admin@corp.ae", "password": "Str0ng-Passphrase!"})
    assert r.status_code == 200
    assert c.post("/sandbox/reset").status_code == 404
    with api.state.engine.connect() as conn:
        assert conn.execute(select(suppliers_master)).first() is None


def test_deactivated_user_loses_session(as_user):
    priya, alex = as_user("priya"), as_user("alex")
    assert alex.get("/requests").status_code == 200
    assert priya.post(f"/admin/users/{alex.user['id']}/active", {"active": False}).status_code == 200
    assert alex.get("/requests").status_code == 401


def _bearer_client(api, key):
    """A browser that keeps no cookies (cross-site frame): only the returned token."""
    from fastapi.testclient import TestClient
    c = TestClient(api)
    r = c.post("/auth/demo", json={"key": key})
    token = r.json()["token"]
    c.cookies.clear()
    return c, {"Authorization": f"Bearer {token}"}


def test_bearer_token_works_without_cookies(api):
    c, h = _bearer_client(api, "sam")
    assert c.get("/requests").status_code == 401          # no cookie, no header
    assert c.get("/requests", headers=h).status_code == 200
    d = c.get("/requests/VR-1002", headers=h).json()
    # No CSRF header needed: a Bearer header is never attached by the browser on its own.
    r = c.post("/requests/VR-1002/approve", headers=h, json={"note": "Reviewed callback evidence.", "version": d["version"], "attest": True})
    assert r.status_code == 200, r.text


def test_bearer_token_still_enforces_maker_checker(api):
    c, h = _bearer_client(api, "alex")
    d = c.get("/requests/VR-1002", headers=h).json()
    r = c.post("/requests/VR-1002/approve", headers=h, json={"note": "Trying to approve.", "version": d["version"], "attest": True})
    assert r.status_code == 403


def test_bad_or_logged_out_bearer_token_refused(api):
    c, h = _bearer_client(api, "sam")
    assert c.get("/requests", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert c.post("/auth/logout", headers=h).status_code == 200
    assert c.get("/requests", headers=h).status_code == 401


def test_sandbox_demo_request_is_reused_then_renewed(as_user):
    alex = as_user("alex")
    first = alex.post("/sandbox/demo-request").json()
    again = alex.post("/sandbox/demo-request").json()
    assert first["ref"] == again["ref"] == "VR-1003" and again["created"] is False
    assert verify(alex, "VR-1003").status_code == 200
    fresh = alex.post("/sandbox/demo-request")
    assert fresh.status_code == 201 and fresh.json()["created"] is True
    d = request_detail(alex, fresh.json()["ref"])
    assert d["status"] == "Needs verification" and d["supplier"]["code"] == "SUP-002"
    assert d["initiated_by"]["name"] == "Lina Haddad"
    assert alex.get("/audit/verify").json()["valid"]


def test_demo_request_not_available_in_production(tmp_path):
    api = create_api(make_settings(tmp_path, mode="production", bootstrap_admin_email="admin@corp.ae",
                                   bootstrap_admin_password="Str0ng-Passphrase!"))
    c = Session(api)
    r = c.c.post("/auth/login", json={"email": "admin@corp.ae", "password": "Str0ng-Passphrase!"})
    assert c.c.post("/sandbox/demo-request", headers={"Authorization": "Bearer " + r.json()["token"]}).status_code == 404
