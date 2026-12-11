"""Business rules. Every rule is enforced here, on the server, inside one transaction.

Roles
  admin    manages users, supplier master import, kill-switch, payment holds, rollback.
           Never approves bank changes.
  maker    logs incoming requests and records the independent callback (verifier).
  checker  second-person approver.

Maker-checker invariants (HTTP 403 when violated)
  * only a checker may approve;
  * the approver can be neither the initiator nor the verifier of that request;
  * with REQUIRE_INDEPENDENT_VERIFIER the verifier cannot be the initiator.
"""
from __future__ import annotations

import csv
import io
import json
import re

from sqlalchemy import and_, func, select
from sqlalchemy.engine import Connection

from . import audit
from .db import (OPEN_STATUSES, bank_change_requests as req_t, get_setting, set_setting,
                 supplier_bank_history as hist_t, suppliers_master as sup_t, users as users_t, utcnow)
from .security import hash_password, password_problems
from .triage import assess
from .uae import EMAIL_RE, validate_trn, validate_uae_iban


class ServiceError(Exception):
    status = 400

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class Invalid(ServiceError):
    status = 422


class Forbidden(ServiceError):
    status = 403


class NotFound(ServiceError):
    status = 404


class Conflict(ServiceError):
    status = 409


class Locked(ServiceError):
    status = 423


def _note(note: str | None, label: str = "note") -> str:
    note = (note or "").strip()
    if not 12 <= len(note) <= 1000:
        raise Invalid(f"Record a {label} of 12–1,000 characters.")
    return note


def _require_role(actor: dict, *roles: str) -> None:
    if actor["role"] not in roles:
        raise Forbidden(f"This action needs the {' or '.join(roles)} role; you are signed in as {actor['role']}.")


def frozen(conn: Connection) -> bool:
    return get_setting(conn, "freeze", "0") == "1"


def _check_not_frozen(conn: Connection) -> None:
    if frozen(conn):
        raise Locked("All pending IBAN changes are frozen by the incident kill-switch. An admin must lift the freeze first.")


# --- reads ----------------------------------------------------------------------

def _supplier_row(conn: Connection, *, supplier_id: int | None = None, code: str | None = None):
    q = select(sup_t)
    q = q.where(sup_t.c.id == supplier_id) if supplier_id is not None else q.where(sup_t.c.code == code)
    row = conn.execute(q).first()
    if not row:
        raise NotFound("Supplier not found.")
    return row


def supplier_dict(row) -> dict:
    return {"id": row.id, "code": row.code, "name": row.name, "trn": row.trn, "domain": row.domain,
            "contact_name": row.contact_name, "contact_phone": row.contact_phone, "contact_email": row.contact_email,
            "iban": row.iban, "bank_code": row.bank_code, "bank_name": row.bank_name,
            "payment_hold": bool(row.payment_hold), "version": row.version,
            "verified_at": row.verified_at.isoformat() if row.verified_at else None}


def list_suppliers(conn: Connection) -> list[dict]:
    return [supplier_dict(r) for r in conn.execute(select(sup_t).order_by(sup_t.c.code))]


def supplier_history(conn: Connection, code: str) -> list[dict]:
    s = _supplier_row(conn, code=code)
    rows = conn.execute(select(hist_t).where(hist_t.c.supplier_id == s.id).order_by(hist_t.c.id))
    return [{"iban": r.iban, "bank_code": r.bank_code, "from": r.effective_from.isoformat(),
             "to": r.effective_to.isoformat() if r.effective_to else None, "source": r.source} for r in rows]


def _user_names(conn: Connection) -> dict[int, dict]:
    return {u.id: {"id": u.id, "name": u.name, "role": u.role} for u in conn.execute(select(users_t))}


def allowed_actions(conn: Connection, actor: dict, row, settings) -> dict:
    """The same rules the write paths enforce, evaluated for the UI."""
    is_frozen = frozen(conn)
    out = {"verify": False, "callback_failed": False, "approve": False, "reject": False, "reason": None}
    if row.status in ("Approved", "Rejected"):
        out["reason"] = "Closed."
        return out
    out["reject"] = actor["role"] in ("maker", "checker", "admin")
    if is_frozen:
        out["reason"] = "Frozen by the incident kill-switch."
        return out
    if row.status == "Needs verification":
        if actor["role"] != "maker":
            out["reason"] = "Waiting for a maker / verifier to call the saved contact."
        elif settings.require_independent_verifier and row.initiated_by == actor["id"]:
            out["reason"] = "You logged this request, so another maker must make the callback."
        else:
            out["verify"] = out["callback_failed"] = True
    elif row.status == "Awaiting approval":
        if actor["role"] != "checker":
            out["reason"] = "Waiting for a checker / approver."
        elif actor["id"] in (row.initiated_by, row.verifier_id):
            out["reason"] = "Maker-checker rule: you initiated or verified this request, so you cannot approve it."
        else:
            out["approve"] = True
    return out


def request_dict(conn: Connection, row, *, actor: dict | None = None, settings=None, names=None,
                 events: bool = False) -> dict:
    names = names or _user_names(conn)
    supplier = supplier_dict(_supplier_row(conn, supplier_id=row.supplier_id))
    iban = validate_uae_iban(row.proposed_iban)
    data = {
        "id": row.id, "ref": row.ref, "status": row.status, "frozen_from": row.frozen_from,
        "supplier": supplier, "sender_email": row.sender_email, "proposed_iban": row.proposed_iban,
        "proposed_iban_masked": iban.masked, "proposed_bank_code": row.proposed_bank_code,
        "proposed_bank_name": iban.bank_name, "message": row.message,
        "risk_level": row.risk_level, "risk_score": row.risk_score, "triage": json.loads(row.triage_json),
        "initiated_by": names.get(row.initiated_by), "verifier": names.get(row.verifier_id),
        "approver": names.get(row.approver_id), "version": row.version,
        "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat(),
    }
    if actor and settings:
        data["can"] = allowed_actions(conn, actor, row, settings)
    if events:
        data["events"] = [audit.row_to_event(e) for e in conn.execute(
            select(audit.audit_events).where(and_(audit.audit_events.c.entity_type == "request",
                                                  audit.audit_events.c.entity_ref == row.ref))
            .order_by(audit.audit_events.c.seq))]
    return data


def _request_row(conn: Connection, ref: str):
    row = conn.execute(select(req_t).where(req_t.c.ref == ref)).first()
    if not row:
        raise NotFound("Request not found.")
    return row


def get_request(conn: Connection, ref: str, actor: dict, settings) -> dict:
    return request_dict(conn, _request_row(conn, ref), actor=actor, settings=settings, events=True)


def list_requests(conn: Connection, actor: dict, settings) -> list[dict]:
    names = _user_names(conn)
    rows = conn.execute(select(req_t).order_by(req_t.c.id.desc())).all()
    return [request_dict(conn, r, actor=actor, settings=settings, names=names) for r in rows]


def metrics(conn: Connection) -> dict:
    counts = dict(conn.execute(select(req_t.c.status, func.count()).group_by(req_t.c.status)).all())
    return {"by_status": counts, "frozen": frozen(conn),
            "holds": conn.execute(select(func.count()).select_from(sup_t).where(sup_t.c.payment_hold.is_(True))).scalar_one()}


# --- intake ---------------------------------------------------------------------

def _duplicates(conn: Connection, iban: str, supplier_id: int, exclude_ref: str | None = None) -> tuple[list[str], list[str]]:
    others = [f"{r.code} {r.name}" for r in conn.execute(
        select(sup_t.c.code, sup_t.c.name).where(and_(sup_t.c.iban == iban, sup_t.c.id != supplier_id)))]
    q = select(req_t.c.ref).where(and_(req_t.c.proposed_iban == iban, req_t.c.supplier_id != supplier_id,
                                       req_t.c.status.in_(OPEN_STATUSES + ("Frozen",))))
    if exclude_ref:
        q = q.where(req_t.c.ref != exclude_ref)
    return others, [r.ref for r in conn.execute(q)]


def preview_triage(conn: Connection, *, supplier_code: str, sender_email: str, iban: str, message: str) -> dict:
    supplier = _supplier_row(conn, code=supplier_code)
    check = validate_uae_iban(iban)
    dup_suppliers, dup_requests = _duplicates(conn, check.iban, supplier.id) if check.valid else ([], [])
    result = assess(message=message, sender_email=sender_email, supplier=supplier_dict(supplier),
                    iban=check.as_dict(), duplicate_suppliers=dup_suppliers, open_requests_for_iban=dup_requests)
    result["iban"] = check.as_dict()
    return result


def create_request(conn: Connection, actor: dict, data: dict, *, ai_text: str | None = None) -> dict:
    _require_role(actor, "maker")
    _check_not_frozen(conn)
    supplier = _supplier_row(conn, code=str(data.get("supplier_code", "")))
    sender = str(data.get("sender_email", "")).strip().lower()
    if not EMAIL_RE.match(sender) or len(sender) > 254:
        raise Invalid("Enter the sender's e-mail address exactly as received.")
    message = str(data.get("message", "")).strip()
    if not 12 <= len(message) <= 4000:
        raise Invalid("Paste the request message (12–4,000 characters).")
    check = validate_uae_iban(str(data.get("proposed_iban", "")))
    if not check.valid:
        raise Invalid(" ".join(check.errors))
    if check.iban == supplier.iban:
        raise Invalid("The proposed IBAN is already the verified IBAN on file; there is nothing to change.")
    dup_suppliers, dup_requests = _duplicates(conn, check.iban, supplier.id)
    triage = assess(message=message, sender_email=sender, supplier=supplier_dict(supplier), iban=check.as_dict(),
                    duplicate_suppliers=dup_suppliers, open_requests_for_iban=dup_requests)
    triage["ai_summary"] = ai_text
    now = utcnow()
    next_id = (conn.execute(select(func.max(req_t.c.id))).scalar() or 0) + 1
    ref = f"VR-{1000 + next_id}"
    conn.execute(req_t.insert().values(
        id=next_id, ref=ref, supplier_id=supplier.id, sender_email=sender, proposed_iban=check.iban,
        proposed_bank_code=check.bank_code, message=message, status="Needs verification", initiated_by=actor["id"],
        risk_level=triage["level"], risk_score=triage["score"], triage_json=json.dumps(triage), version=1,
        created_at=now, updated_at=now))
    audit.append(conn, actor=actor, action="request.created", entity_type="request", entity_ref=ref, payload={
        "supplier": supplier.code, "sender": sender, "proposed_iban": check.masked,
        "proposed_iban_sha256": _digest(check.iban), "risk": f"{triage['level']} {triage['score']}",
        "signals": [s["code"] for s in triage["signals"]]})
    return {"ref": ref, "triage": triage}


def _digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()


def _guarded_update(conn: Connection, row, values: dict) -> None:
    result = conn.execute(req_t.update().where(and_(req_t.c.id == row.id, req_t.c.version == row.version))
                          .values(**values, version=row.version + 1, updated_at=utcnow()))
    if result.rowcount != 1:
        raise Conflict("This request was changed by someone else a moment ago. Reload and review it again.")


def _check_version(row, expected: int | None) -> None:
    if expected is not None and int(expected) != row.version:
        raise Conflict("This request changed since you opened it. Reload and review it again.")


# --- workflow -------------------------------------------------------------------

def record_callback(conn: Connection, actor: dict, ref: str, data: dict, settings) -> dict:
    _require_role(actor, "maker")
    _check_not_frozen(conn)
    row = _request_row(conn, ref)
    _check_version(row, data.get("version"))
    if row.status != "Needs verification":
        raise Conflict(f"A callback can only be recorded on a request that needs verification (this one is {row.status}).")
    if settings.require_independent_verifier and row.initiated_by == actor["id"]:
        raise Forbidden("Independent verification: you logged this request, so another maker must make the callback.")
    if not data.get("used_saved_contact"):
        raise Invalid("Confirm that you called the saved supplier contact on the saved number, not a number from the request.")
    suffix = re.sub(r"\D", "", str(data.get("confirmed_suffix", "")))
    if suffix != row.proposed_iban[-4:]:
        raise Invalid("The last four IBAN digits confirmed on the call do not match the proposed IBAN. Do not proceed: close it as a failed callback.")
    note = _note(data.get("note"), "callback evidence note")
    supplier = _supplier_row(conn, supplier_id=row.supplier_id)
    _guarded_update(conn, row, {"status": "Awaiting approval", "verifier_id": actor["id"]})
    audit.append(conn, actor=actor, action="request.callback_verified", entity_type="request", entity_ref=ref, payload={
        "contact": supplier.contact_name, "number_called": supplier.contact_phone,
        "confirmed_suffix": suffix, "note": note})
    return {"ref": ref, "status": "Awaiting approval"}


def callback_failed(conn: Connection, actor: dict, ref: str, data: dict, settings) -> dict:
    _require_role(actor, "maker")
    row = _request_row(conn, ref)
    _check_version(row, data.get("version"))
    if row.status != "Needs verification":
        raise Conflict("Only an unverified request can be closed as a failed callback.")
    note = _note(data.get("note"), "failure note")
    _guarded_update(conn, row, {"status": "Rejected", "verifier_id": actor["id"]})
    audit.append(conn, actor=actor, action="request.callback_failed", entity_type="request", entity_ref=ref,
                 payload={"note": note})
    return {"ref": ref, "status": "Rejected"}


def approve(conn: Connection, actor: dict, ref: str, data: dict, settings) -> dict:
    _require_role(actor, "checker")
    row = _request_row(conn, ref)
    if actor["id"] in (row.initiated_by, row.verifier_id):
        raise Forbidden("Maker-checker violation: the approver cannot be the person who initiated or verified this request.")
    _check_not_frozen(conn)
    _check_version(row, data.get("version"))
    if row.status != "Awaiting approval" or not row.verifier_id:
        raise Conflict(f"Only a verified request awaiting approval can be approved (this one is {row.status}).")
    if not data.get("attest"):
        raise Invalid("Confirm that you reviewed the callback evidence and the proposed IBAN.")
    note = _note(data.get("note"), "approval note")
    supplier = _supplier_row(conn, supplier_id=row.supplier_id)
    if supplier.payment_hold:
        raise Locked("This supplier is under a payment hold. An admin must lift it before any change is approved.")
    dup_suppliers, _ = _duplicates(conn, row.proposed_iban, supplier.id)
    if dup_suppliers:
        raise Conflict("This IBAN now belongs to another supplier on file: " + ", ".join(dup_suppliers) + ".")
    _guarded_update(conn, row, {"status": "Approved", "approver_id": actor["id"]})
    now = utcnow()
    check = validate_uae_iban(row.proposed_iban)
    updated = conn.execute(sup_t.update().where(and_(sup_t.c.id == supplier.id, sup_t.c.version == supplier.version))
                           .values(iban=row.proposed_iban, bank_code=check.bank_code, bank_name=check.bank_name,
                                   verified_at=now, version=supplier.version + 1))
    if updated.rowcount != 1:
        raise Conflict("The supplier record changed while you were approving. Reload and try again.")
    conn.execute(hist_t.update().where(and_(hist_t.c.supplier_id == supplier.id, hist_t.c.effective_to.is_(None)))
                 .values(effective_to=now))
    conn.execute(hist_t.insert().values(supplier_id=supplier.id, iban=row.proposed_iban, bank_code=check.bank_code,
                                        effective_from=now, source="approved_change", request_id=row.id))
    audit.append(conn, actor=actor, action="request.approved", entity_type="request", entity_ref=ref, payload={
        "note": note, "supplier": supplier.code, "from_iban": validate_uae_iban(supplier.iban).masked,
        "to_iban": check.masked, "verifier_id": row.verifier_id, "initiator_id": row.initiated_by})
    return {"ref": ref, "status": "Approved"}


def reject(conn: Connection, actor: dict, ref: str, data: dict, settings) -> dict:
    _require_role(actor, "maker", "checker", "admin")
    row = _request_row(conn, ref)
    _check_version(row, data.get("version"))
    if row.status not in OPEN_STATUSES + ("Frozen",):
        raise Conflict("This request is already closed.")
    note = _note(data.get("note"), "rejection note")
    _guarded_update(conn, row, {"status": "Rejected"})
    audit.append(conn, actor=actor, action="request.rejected", entity_type="request", entity_ref=ref,
                 payload={"note": note, "previous_status": row.status})
    return {"ref": ref, "status": "Rejected"}


# --- incident controls ----------------------------------------------------------

def freeze_all(conn: Connection, actor: dict, data: dict) -> dict:
    _require_role(actor, "admin")
    if frozen(conn):
        raise Conflict("The kill-switch is already active.")
    note = _note(data.get("note"), "incident note")
    rows = conn.execute(select(req_t).where(req_t.c.status.in_(OPEN_STATUSES))).all()
    for row in rows:
        _guarded_update(conn, row, {"status": "Frozen", "frozen_from": row.status})
    set_setting(conn, "freeze", "1")
    audit.append(conn, actor=actor, action="incident.freeze_all", entity_type="system", entity_ref="kill-switch",
                 payload={"note": note, "frozen": [r.ref for r in rows]})
    return {"frozen": [r.ref for r in rows]}


def lift_freeze(conn: Connection, actor: dict, data: dict) -> dict:
    _require_role(actor, "admin")
    if not frozen(conn):
        raise Conflict("The kill-switch is not active.")
    note = _note(data.get("note"), "incident note")
    rows = conn.execute(select(req_t).where(req_t.c.status == "Frozen")).all()
    for row in rows:
        _guarded_update(conn, row, {"status": row.frozen_from or "Needs verification", "frozen_from": None})
    set_setting(conn, "freeze", "0")
    audit.append(conn, actor=actor, action="incident.freeze_lifted", entity_type="system", entity_ref="kill-switch",
                 payload={"note": note, "restored": [r.ref for r in rows]})
    return {"restored": [r.ref for r in rows]}


def set_payment_hold(conn: Connection, actor: dict, code: str, data: dict) -> dict:
    _require_role(actor, "admin")
    s = _supplier_row(conn, code=code)
    hold = bool(data.get("hold"))
    note = _note(data.get("note"), "hold note")
    conn.execute(sup_t.update().where(sup_t.c.id == s.id).values(payment_hold=hold, version=s.version + 1))
    audit.append(conn, actor=actor, action="supplier.payment_hold_set" if hold else "supplier.payment_hold_lifted",
                 entity_type="supplier", entity_ref=s.code, payload={"note": note})
    return {"code": s.code, "payment_hold": hold}


def rollback_supplier(conn: Connection, actor: dict, code: str, data: dict) -> dict:
    """Restore the last verified IBAN before the current one and place a payment hold."""
    _require_role(actor, "admin")
    s = _supplier_row(conn, code=code)
    note = _note(data.get("note"), "rollback note")
    history = conn.execute(select(hist_t).where(hist_t.c.supplier_id == s.id).order_by(hist_t.c.id.desc())).all()
    previous = next((h for h in history if h.iban != s.iban), None)
    if not previous:
        raise Conflict("There is no earlier verified IBAN to roll back to.")
    now = utcnow()
    check = validate_uae_iban(previous.iban)
    conn.execute(sup_t.update().where(and_(sup_t.c.id == s.id, sup_t.c.version == s.version)).values(
        iban=previous.iban, bank_code=check.bank_code, bank_name=check.bank_name, payment_hold=True,
        verified_at=previous.effective_from, version=s.version + 1))
    conn.execute(hist_t.update().where(and_(hist_t.c.supplier_id == s.id, hist_t.c.effective_to.is_(None)))
                 .values(effective_to=now))
    conn.execute(hist_t.insert().values(supplier_id=s.id, iban=previous.iban, bank_code=check.bank_code,
                                        effective_from=now, source="incident_rollback"))
    audit.append(conn, actor=actor, action="supplier.rolled_back", entity_type="supplier", entity_ref=s.code, payload={
        "note": note, "from_iban": validate_uae_iban(s.iban).masked, "to_iban": check.masked, "payment_hold": True})
    return {"code": s.code, "iban": check.masked, "payment_hold": True}


# --- supplier master and users ---------------------------------------------------

IMPORT_COLUMNS = ["code", "name", "trn", "domain", "contact_name", "contact_phone", "contact_email", "iban"]


def add_supplier(conn: Connection, actor: dict | None, rec: dict, *, source: str = "csv_import") -> dict:
    code = str(rec.get("code", "")).strip().upper()
    if not re.fullmatch(r"[A-Z0-9-]{3,32}", code):
        raise Invalid("Supplier code must be 3–32 letters, digits or hyphens.")
    name = str(rec.get("name", "")).strip()
    if not 2 <= len(name) <= 160:
        raise Invalid("Supplier name is required.")
    trn = validate_trn(rec.get("trn", ""))
    if not trn["valid"]:
        raise Invalid(" ".join(trn["errors"]))
    domain = str(rec.get("domain", "")).strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise Invalid("Enter the supplier's e-mail domain, e.g. supplier.ae.")
    contact_email = str(rec.get("contact_email", "")).strip().lower()
    if not EMAIL_RE.match(contact_email):
        raise Invalid("Enter a valid saved contact e-mail.")
    phone = str(rec.get("contact_phone", "")).strip()
    if len(re.sub(r"\D", "", phone)) < 8:
        raise Invalid("Enter the saved callback number with country code.")
    contact_name = str(rec.get("contact_name", "")).strip()
    if len(contact_name) < 2:
        raise Invalid("Enter the saved contact's name.")
    check = validate_uae_iban(rec.get("iban", ""))
    if not check.valid:
        raise Invalid(" ".join(check.errors))
    if conn.execute(select(sup_t.c.id).where(sup_t.c.code == code)).first():
        raise Conflict(f"{code} already exists. Bank details on file change only through a verified change request.")
    dup = conn.execute(select(sup_t.c.code).where(sup_t.c.iban == check.iban)).first()
    if dup:
        raise Conflict(f"This IBAN already belongs to supplier {dup.code}.")
    now = utcnow()
    result = conn.execute(sup_t.insert().values(
        code=code, name=name, trn=trn["trn"], domain=domain, contact_name=contact_name, contact_phone=phone,
        contact_email=contact_email, iban=check.iban, bank_code=check.bank_code, bank_name=check.bank_name,
        payment_hold=False, version=1, verified_at=now, created_at=now))
    conn.execute(hist_t.insert().values(supplier_id=result.inserted_primary_key[0], iban=check.iban,
                                        bank_code=check.bank_code, effective_from=now, source=source))
    audit.append(conn, actor=actor, action="supplier.onboarded", entity_type="supplier", entity_ref=code, payload={
        "name": name, "trn": trn["trn"], "domain": domain, "iban": check.masked, "source": source})
    return {"code": code}


def import_suppliers(conn: Connection, actor: dict, csv_text: str) -> dict:
    _require_role(actor, "admin")
    reader = csv.DictReader(io.StringIO(csv_text))
    missing = [c for c in IMPORT_COLUMNS if c not in (reader.fieldnames or [])]
    if missing:
        raise Invalid("CSV is missing columns: " + ", ".join(missing))
    added, errors = [], []
    for line, rec in enumerate(reader, start=2):
        if line > 5001:
            errors.append({"line": line, "error": "Import is limited to 5,000 rows per file."})
            break
        try:
            with conn.begin_nested():
                added.append(add_supplier(conn, actor, rec)["code"])
        except ServiceError as exc:
            errors.append({"line": line, "code": rec.get("code"), "error": exc.message})
    return {"added": added, "errors": errors}


def user_dict(row) -> dict:
    return {"id": row.id, "email": row.email, "name": row.name, "role": row.role, "active": bool(row.active)}


def list_users(conn: Connection, actor: dict) -> list[dict]:
    _require_role(actor, "admin")
    return [user_dict(r) for r in conn.execute(select(users_t).order_by(users_t.c.id))]


def create_user(conn: Connection, actor: dict | None, data: dict, *, demo_key: str | None = None) -> dict:
    if actor is not None:
        _require_role(actor, "admin")
    email = str(data.get("email", "")).strip().lower()
    if not EMAIL_RE.match(email):
        raise Invalid("Enter a valid e-mail address.")
    role = str(data.get("role", ""))
    if role not in ("admin", "maker", "checker"):
        raise Invalid("Role must be admin, maker or checker.")
    name = str(data.get("name", "")).strip()
    if not 2 <= len(name) <= 120:
        raise Invalid("Enter the person's name.")
    password = str(data.get("password", ""))
    if demo_key is None and password_problems(password):
        raise Invalid(" ".join(password_problems(password)))
    if conn.execute(select(users_t.c.id).where(users_t.c.email == email)).first():
        raise Conflict("A user with this e-mail already exists.")
    result = conn.execute(users_t.insert().values(email=email, name=name, role=role, password_hash=hash_password(password),
                                                  active=True, demo_key=demo_key, created_at=utcnow()))
    audit.append(conn, actor=actor, action="user.created", entity_type="user", entity_ref=email,
                 payload={"name": name, "role": role})
    return {"id": result.inserted_primary_key[0], "email": email, "role": role}


def set_user_active(conn: Connection, actor: dict, user_id: int, active: bool) -> dict:
    _require_role(actor, "admin")
    if user_id == actor["id"] and not active:
        raise Invalid("You cannot deactivate your own account.")
    row = conn.execute(select(users_t).where(users_t.c.id == user_id)).first()
    if not row:
        raise NotFound("User not found.")
    conn.execute(users_t.update().where(users_t.c.id == user_id).values(active=active))
    audit.append(conn, actor=actor, action="user.activated" if active else "user.deactivated", entity_type="user",
                 entity_ref=row.email, payload={})
    return {"id": user_id, "active": active}
