"""Live Sandbox Mode data: fictional UAE suppliers, people and requests.

Every name, domain, phone number and IBAN here is invented. IBANs carry valid
MOD-97 check digits so the validator can be demonstrated, but the account numbers
are synthetic and must never be used for a payment.
"""
from __future__ import annotations

import secrets

from sqlalchemy.engine import Connection

from . import services
from .uae import iban_check_digits


def demo_iban(bank_code: str, account: str) -> str:
    bban = bank_code + account.rjust(16, "0")
    return "AE" + iban_check_digits("AE", bban) + bban


DEMO_USERS = [
    ("priya", "Priya Raman", "admin", "priya.admin@verifydesk.example"),
    ("lina", "Lina Haddad", "maker", "lina.intake@verifydesk.example"),
    ("alex", "Alex Morgan", "maker", "alex.verifier@verifydesk.example"),
    ("sam", "Sam Patel", "checker", "sam.approver@verifydesk.example"),
    ("noor", "Noor Al Mansoori", "checker", "noor.approver@verifydesk.example"),
]

DEMO_SUPPLIERS = [
    {"code": "SUP-001", "name": "Cedar Office Supplies LLC", "trn": "100384920100003", "domain": "cedar-office.ae",
     "contact_name": "Maya Thomas", "contact_phone": "+971 4 555 0101", "contact_email": "maya.thomas@cedar-office.ae",
     "iban": demo_iban("033", "1000204812")},
    {"code": "SUP-002", "name": "Atlas Fleet Parts Trading", "trn": "100517388200003", "domain": "atlas-parts.ae",
     "contact_name": "Omar Ali", "contact_phone": "+971 4 555 0102", "contact_email": "omar.ali@atlas-parts.ae",
     "iban": demo_iban("026", "2000615077")},
    {"code": "SUP-003", "name": "Harbour Facilities Management", "trn": "100772019300003", "domain": "harbourfm.ae",
     "contact_name": "Leena Joseph", "contact_phone": "+971 2 555 0103", "contact_email": "leena.joseph@harbourfm.ae",
     "iban": demo_iban("035", "3000930211")},
    {"code": "SUP-004", "name": "Dune Logistics FZE", "trn": "100248816400003", "domain": "dunelogistics.ae",
     "contact_name": "Rashid Khan", "contact_phone": "+971 6 555 0104", "contact_email": "rashid.khan@dunelogistics.ae",
     "iban": demo_iban("030", "4000118802")},
]


def seed_sandbox(conn: Connection, settings) -> None:
    users = {}
    for key, name, role, email in DEMO_USERS:
        created = services.create_user(conn, None, {"email": email, "name": name, "role": role,
                                                    "password": secrets.token_urlsafe(24)}, demo_key=key)
        users[key] = {"id": created["id"], "name": name, "role": role, "email": email}
    admin = users["priya"]
    for rec in DEMO_SUPPLIERS:
        services.add_supplier(conn, admin, rec, source="sandbox_seed")

    lina, alex = users["lina"], users["alex"]
    cedar_current = DEMO_SUPPLIERS[0]["iban"]
    services.create_request(conn, lina, {
        "supplier_code": "SUP-004", "sender_email": "accounts.dune@gmail.com", "proposed_iban": cedar_current,
        "message": "Hello, Dune Logistics accounts here. Our bank has changed, please send all outstanding invoices "
                   "to the new IBAN from today. For questions call me on +971 50 555 0199."})
    services.create_request(conn, lina, {
        "supplier_code": "SUP-003", "sender_email": "finance@harbourfm.ae", "proposed_iban": demo_iban("040", "5531007731"),
        "message": "New account for the next billing cycle, effective from 1 January. No urgent payment is requested."})
    services.record_callback(conn, alex, "VR-1002", {
        "used_saved_contact": True, "confirmed_suffix": demo_iban("040", "5531007731")[-4:],
        "note": "Called Leena Joseph on the saved number +971 2 555 0103; she confirmed the new RAKBANK account and last four digits."},
        settings)
    services.create_request(conn, lina, {
        "supplier_code": "SUP-002", "sender_email": "accounts@atlas-parts.ae", "proposed_iban": demo_iban("050", "6150442977"),
        "message": "We are moving our business account to ADIB. Please confirm the change through your usual contact at Atlas."})
    services.create_request(conn, lina, {
        "supplier_code": "SUP-001", "sender_email": "billing@cedar-0ffice.ae", "proposed_iban": demo_iban("024", "7812009934"),
        "message": "URGENT: please use the new bank account today, our usual account is under review. "
                   "Do not call the old number, it is no longer in service. Keep this confidential until the audit ends."})


DEMO_REQUEST_MESSAGE = ("We are moving our business account to ADIB. Please confirm the change through your "
                        "usual contact at Atlas.")


def seed_demo_request(conn: Connection) -> dict:
    """Return an open Atlas request that a verifier can work on, creating one if none is waiting.

    Many visitors share one sandbox, so the guided demo must never find its first step already done.
    """
    from sqlalchemy import and_, select
    from .db import bank_change_requests as req_t, suppliers_master as sup_t, users as users_t

    lina = conn.execute(select(users_t).where(users_t.c.demo_key == "lina")).first()
    atlas = conn.execute(select(sup_t).where(sup_t.c.code == "SUP-002")).first()
    if not lina or not atlas:
        raise services.NotFound("Sandbox data is missing. Ask the admin persona to reset the sandbox.")
    waiting = conn.execute(select(req_t.c.ref).where(and_(
        req_t.c.supplier_id == atlas.id, req_t.c.status == "Needs verification",
        req_t.c.initiated_by == lina.id, req_t.c.verifier_id.is_(None))).order_by(req_t.c.id.desc()).limit(1)).first()
    if waiting:
        return {"ref": waiting.ref, "created": False}
    actor = {"id": lina.id, "name": lina.name, "role": lina.role, "email": lina.email}
    iban = demo_iban("050", f"{secrets.randbelow(10**10):010d}")
    created = services.create_request(conn, actor, {"supplier_code": "SUP-002", "sender_email": "accounts@atlas-parts.ae",
                                                    "proposed_iban": iban, "message": DEMO_REQUEST_MESSAGE})
    return {"ref": created["ref"], "created": True}
