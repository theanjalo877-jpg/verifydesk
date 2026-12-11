"""Compliance exports: machine-readable JSON and an executive PDF, both carrying the chain head."""
from __future__ import annotations

import hashlib
import json

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.engine import Connection

from . import audit, services
from .db import audit_events, utcnow

_TRANSLATE = str.maketrans({"—": "-", "–": "-", "→": "->", "·": "-", "‘": "'", "’": "'",
                            "“": '"', "”": '"', "…": "...", "•": "*", "≥": ">="})


def _latin(text) -> str:
    return str(text).translate(_TRANSLATE).encode("latin-1", "replace").decode("latin-1")


def build_bundle(conn: Connection, actor: dict, settings) -> dict:
    chain = audit.verify_chain(conn)
    events = [audit.row_to_event(r) for r in conn.execute(select(audit_events).order_by(audit_events.c.seq))]
    bundle = {
        "product": "VerifyDesk", "mode": settings.mode, "exported_at": utcnow().isoformat(),
        "exported_by": {"name": actor["name"], "role": actor["role"]},
        "chain_verification": chain,
        "metrics": services.metrics(conn),
        "suppliers": services.list_suppliers(conn),
        "requests": services.list_requests(conn, actor, settings),
        "audit_events": events,
        "how_to_verify": "For each event, SHA-256(prev_hash + canonical JSON of {seq, occurred_at, actor_id, actor_name, "
                         "actor_role, action, entity_type, entity_ref, payload}) must equal event_hash; the first "
                         "prev_hash is 64 zeros. Canonical JSON: sorted keys, separators (',', ':'), UTF-8.",
    }
    if settings.sandbox:
        bundle["disclaimer"] = "Live Sandbox Mode: fictional suppliers and synthetic IBANs. Not evidence of any real transaction."
    body = json.dumps(bundle, sort_keys=True, ensure_ascii=False, default=str)
    bundle["bundle_sha256"] = hashlib.sha256(body.encode()).hexdigest()
    return bundle


class _Report(FPDF):
    def header(self):
        self.set_fill_color(16, 44, 55)
        self.rect(0, 0, 210, 18, "F")
        self.set_text_color(158, 235, 213)
        self.set_font("Helvetica", "B", 12)
        self.set_xy(12, 5)
        self.cell(0, 8, "VerifyDesk  |  Supplier bank-change compliance report")
        self.set_text_color(23, 44, 54)
        self.ln(16)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(102, 124, 132)
        self.cell(0, 6, f"Page {self.page_no()}  -  generated {utcnow():%d %b %Y %H:%M} UTC", align="C")


def build_pdf(conn: Connection, actor: dict, settings) -> bytes:
    bundle = build_bundle(conn, actor, settings)
    chain, m = bundle["chain_verification"], bundle["metrics"]
    pdf = _Report(format="A4")
    pdf.set_auto_page_break(True, 16)
    pdf.set_margins(12, 22, 12)
    pdf.add_page()
    w = pdf.epw

    def h(text, size=13):
        pdf.set_font("Helvetica", "B", size)
        pdf.multi_cell(w, 7, _latin(text), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    def p(text, size=9.5, style=""):
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(w, 5, _latin(text), new_x="LMARGIN", new_y="NEXT")

    h("Executive summary", 15)
    if settings.sandbox:
        pdf.set_text_color(155, 76, 69)
        p("LIVE SANDBOX MODE - fictional suppliers and synthetic IBANs. Not evidence of a real transaction.", 9, "B")
        pdf.set_text_color(23, 44, 54)
    p(f"Exported by {actor['name']} ({actor['role']}) on {bundle['exported_at'][:19].replace('T', ' ')} UTC.")
    p("Every supplier bank-detail change below was handled under maker-checker control: logged by a maker, "
      "confirmed by an independent callback to the saved supplier contact, and approved by a different checker. "
      "Approval updates the supplier master inside VerifyDesk only; it never releases a payment.")
    pdf.ln(2)
    status = m["by_status"]
    rows = [("Needs verification", status.get("Needs verification", 0)), ("Awaiting approval", status.get("Awaiting approval", 0)),
            ("Approved", status.get("Approved", 0)), ("Rejected", status.get("Rejected", 0)), ("Frozen", status.get("Frozen", 0)),
            ("Suppliers on payment hold", m["holds"]), ("Kill-switch active", "Yes" if m["frozen"] else "No")]
    pdf.set_font("Helvetica", "", 9.5)
    for label, value in rows:
        pdf.cell(70, 6, _latin(label), border="B")
        pdf.cell(30, 6, _latin(value), border="B", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    h("Audit-chain integrity")
    if chain["valid"]:
        pdf.set_text_color(25, 107, 76)
        p(f"VERIFIED - {chain['events']} events, SHA-256 hash chain intact.", 10, "B")
    else:
        pdf.set_text_color(155, 76, 69)
        p(f"BROKEN at event {chain['broken_at']}: {chain['reason']}", 10, "B")
    pdf.set_text_color(23, 44, 54)
    p(f"Chain head: {chain.get('head') or '-'}", 8)
    p(f"Bundle SHA-256 (JSON export of the same data): {bundle['bundle_sha256']}", 8)
    pdf.ln(3)

    h("Bank-change requests")
    pdf.set_font("Helvetica", "B", 8.5)
    cols = [(20, "Ref"), (52, "Supplier"), (30, "Status"), (22, "Risk"), (62, "Proposed IBAN")]
    for width, title in cols:
        pdf.cell(width, 6, title, border="B")
    pdf.ln()
    pdf.set_font("Helvetica", "", 8.5)
    for r in bundle["requests"]:
        values = [r["ref"], r["supplier"]["name"][:30], r["status"], f"{r['risk_level']} {r['risk_score']}", r["proposed_iban_masked"]]
        for (width, _), value in zip(cols, values):
            pdf.cell(width, 6, _latin(value), border="B")
        pdf.ln()
    pdf.ln(4)

    h("Decision trail")
    for r in bundle["requests"]:
        detail = services.get_request(conn, r["ref"], actor, settings)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.multi_cell(w, 5.5, _latin(f"{r['ref']}  {r['supplier']['name']}  -  {r['status']}"), new_x="LMARGIN", new_y="NEXT")
        for e in detail["events"]:
            note = e["payload"].get("note", "")
            line = f"#{e['seq']}  {e['occurred_at'][:19].replace('T', ' ')}  {e['actor_name']} ({e['actor_role']})  {e['action']}"
            p(line + (f"\n      {note}" if note else ""), 8)
            p(f"      hash {e['event_hash'][:32]}...", 7)
        pdf.ln(2)

    other = [e for e in bundle["audit_events"] if e["entity_type"] != "request"]
    if other:
        h("System, supplier and incident events")
        for e in other:
            p(f"#{e['seq']}  {e['occurred_at'][:19].replace('T', ' ')}  {e['actor_name']}  {e['action']}  {e['entity_ref']}", 8)
    return bytes(pdf.output())
