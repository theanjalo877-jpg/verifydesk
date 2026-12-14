# VerifyDesk

**Supplier bank-change control for UAE finance teams.** No supplier IBAN changes until an independent callback and a second person say so.

An independent, AI-assisted portfolio project by Anjalo Theophine Wilson. Version 3 replaces the browser-only demo with a real server: authenticated sessions, role-based access, maker-checker rules enforced with HTTP 403, a persistent database and a SHA-256 hash-chained audit log. The audit that motivated the rebuild is in [`docs/ARCHITECTURE_AUDIT.md`](docs/ARCHITECTURE_AUDIT.md).

## What it does

Business Email Compromise usually works by persuading one person in accounts payable to type a new IBAN into the ERP. VerifyDesk sits in front of that edit:

1. **Request logged.** A maker records the request exactly as received. Nothing in the supplier master changes.
2. **Automatic triage (advisory).** The server validates the 23-character UAE IBAN (ISO 13616 MOD-97 and the CBUAE bank code), flags IBANs already used by another supplier, scores look-alike and free-mail sender domains (Levenshtein distance and homoglyphs), and reads the message for pressure, secrecy and "call me on this new number" tactics. Triage never approves or skips a step.
3. **Out-of-band callback.** A *different* maker calls the contact number locked in the supplier master and records the last four IBAN digits the supplier reads back. The server checks that the digits match.
4. **Independent approval.** A checker approves. The server refuses (403) any approver who initiated or verified the request, any maker and any admin, whatever the browser sends.
5. **Master updated, trail sealed.** The supplier master and its bank history change in the same transaction as the hash-chained audit event.

Incident controls: an admin **kill-switch** ("Freeze all pending IBAN changes", HTTP 423 until lifted), per-supplier **payment holds**, one-step **rollback** to the last verified IBAN, an **executive PDF** and a **verifiable JSON** export, and **encrypted snapshots**.

## Roles

| Role | Can | Cannot |
|---|---|---|
| Maker / Verifier | Log requests; record the callback on someone else's request; reject | Approve anything; verify a request they logged |
| Checker / Approver | Approve requests they neither logged nor verified; reject | Log or verify requests |
| Admin | Kill-switch, payment holds, rollback, supplier import, users | Approve or verify bank changes |

## Run it

Python 3.12.

```bash
python -m pip install -r requirements.txt
```

**Streamlit** (one process, Python session bridge for the portal, separate API at `/api`):

```bash
streamlit run app.py
```

**Standalone web deployment** (for example behind TLS at `portal.yourcompany.ae`):

```bash
uvicorn verifydesk.server:app --host 0.0.0.0 --port 8000 --proxy-headers
```

The SQLite database is created at `data/verifydesk.db`. On Streamlit Community Cloud the file system is temporary, so sandbox data resets when the app restarts.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `VERIFYDESK_MODE` | `sandbox` | `sandbox`: demo personas, fictional data, reset button. `production`: password sign-in only, no demo data, no API docs |
| `DATABASE_URL` | `sqlite:///data/verifydesk.db` | PostgreSQL or Supabase: `postgresql://user:pass@host:5432/db` (driver included) |
| `VERIFYDESK_BOOTSTRAP_ADMIN_EMAIL` / `_PASSWORD` | unset | Creates the first admin in an empty production database |
| `VERIFYDESK_REQUIRE_INDEPENDENT_VERIFIER` | `1` | The callback must be made by someone other than the person who logged the request |
| `VERIFYDESK_SESSION_HOURS` | `8` | Session lifetime |
| `VERIFYDESK_AI_TRIAGE` | `0` | `1` adds an optional Claude-written summary to triage (needs `anthropic` and `ANTHROPIC_API_KEY`). It is labelled advisory and never changes the score or the workflow |
| `VERIFYDESK_BACKUP_KEY` | unset | Fernet key for encrypted snapshots |

Keep secrets in your host's secret manager, never in the repository.

Set `DATABASE_URL` at the top level of Streamlit Secrets or in the environment. Remote PostgreSQL connections default to `sslmode=require`. The Supabase transaction pooler on port 6543 is supported. Use separate sandbox and production databases. Startup creates tables and seeds an empty sandbox. If PostgreSQL initialisation fails in sandbox mode, check the server logs and `/api/health` for the active database. The local `data/verifydesk_local.db` is temporary on Cloud and never synchronises to Supabase. Restart after correcting the connection. Production fails closed.

## Live Sandbox Mode

The default mode is meant for portfolio visitors. The rules, sessions and audit chain are real; the suppliers, people and IBANs are fictional, and the IBANs are synthetic numbers that pass the checksum.

Click **Enter sandbox** (or any persona card) and you land straight in the verification inbox with an Atlas Fleet Parts request open. A session bar stays at the top with one-click role pills (Alex Morgan · Verifier, Sam Patel · Approver, Priya Raman · Admin, plus Lina and Noor under More) and a guided strip:

1. Verify the UAE IBAN and record the callback as Alex.
2. Switch to Sam Patel and approve.
3. Export the PDF/JSON audit trail.

Because visitors share one sandbox, the demo request is reused while it waits for a callback, and a fresh one (logged by Lina) is created when it has moved on. Things to try: approve as Alex, or call the API without credentials; the server refuses. VR-1001 asks to pay Dune Logistics into Cedar's IBAN (duplicate); VR-1004 comes from the look-alike `cedar-0ffice.ae`.

Never enter real bank or personal details in the sandbox.

## Encrypted daily snapshots

```bash
python -m verifydesk.backup keygen
```

Store the key in a secret manager as `VERIFYDESK_BACKUP_KEY`, then schedule a daily snapshot with cron, a systemd timer or your platform's scheduler:

```bash
python -m verifydesk.backup create --dir /var/backups/verifydesk --keep 30
```

Each snapshot is encrypted (Fernet), excludes live session tokens, and records the audit-chain head. `verify <file>` re-checks the whole chain inside the snapshot; `restore <file>` only writes into an empty database and refuses a snapshot whose chain is broken. Copy snapshots to separate storage.

## Supplier master import

Admins can paste a CSV exported from SAP, Oracle, Zoho Books, Tally, QuickBooks or any ERP:

```
code,name,trn,domain,contact_name,contact_phone,contact_email,iban
```

Each row is validated (IBAN checksum, 15-digit TRN starting `100`, duplicate IBANs) in its own savepoint. Existing suppliers are never overwritten by an import.

## Tests

```bash
python -m pip install -r requirements-dev.txt
```

```bash
python -m pytest
```

Tests cover IBAN, TRN and look-alike rules; maker-checker bypass attempts (403), including users promoted to checker after they logged or verified a request; CSRF; the kill-switch (423); stale versions (409); duplicate IBANs; payment holds; rollback; the append-only triggers and tamper detection; concurrent approvals (exactly one wins), concurrent intake and 200 parallel audit appends; exports; Bearer-token sessions and the sandbox demo request; and snapshot encryption, retention and restore.

## Architecture

```
app.py                 Streamlit entry: st.App serves streamlit_ui.py and mounts the API at /api
streamlit_ui.py        embeds verifydesk.html full width
verifydesk.html        portal: executive guide plus the signed-in workspace (no external scripts)
verifydesk/server.py   standalone FastAPI app: portal at /, API at /api, security headers
verifydesk/api.py      routes, sessions (Bearer token, or HttpOnly cookie + CSRF double submit), login throttle
verifydesk/services.py every business rule, run inside one write transaction
verifydesk/db.py       SQLAlchemy schema; SQLite (WAL, BEGIN IMMEDIATE) or PostgreSQL (advisory lock)
verifydesk/audit.py    hash chain: event_hash = SHA-256(prev_hash + canonical JSON)
verifydesk/uae.py      UAE IBAN, bank codes, TRN, domain similarity
verifydesk/triage.py   rule-based risk signals; optional AI summary
verifydesk/export.py   JSON bundle and executive PDF
verifydesk/backup.py   encrypted snapshots
```

## Limitations

VerifyDesk is a portfolio project, not a certified or audited product, and no customer deployment or measured fraud reduction is claimed.

- No multi-factor authentication or SSO yet; add both before real use.
- The portal keeps its session token in the tab's `sessionStorage` and sends it as a Bearer header, because when a host such as Streamlit Community Cloud serves the app inside a cross-site frame, browsers can withhold its cookies. Scripts on the page could read that token, so the portal escapes all server text and the standalone server sends a strict Content-Security-Policy. A deployment on its own domain can rely on the HttpOnly cookie alone.
- The login throttle is per process. Use a shared store or the edge proxy when running several workers.
- The audit chain is tamper-evident, not tamper-proof: a database superuser can still rewrite it, but the verifier and any earlier export or snapshot will show the break. Anchor chain heads externally for stronger guarantees.
- The bank-code table is a reference list to confirm against the current CBUAE register; unknown codes produce a warning, not an error.
- The TRN check is a format check only; confirm registrations with the FTA.
- No bank, payment, telephone or e-mail integration: callbacks are made by people and recorded here.
- PostgreSQL support (advisory lock, append-only trigger) is implemented but has not yet been run against a live PostgreSQL or Supabase server; the test suite uses SQLite.
- No independent penetration test has been carried out.

The Streamlit component passes workspace actions into Python. The server keeps the bearer token in the individual Streamlit session and invokes FastAPI in process. The standalone site retains its HTTP API. To exercise the browser workflow, install Playwright and Chromium, start a fresh sandbox, and run `python tests/browser_sandbox.py http://127.0.0.1:8501`. This test approves a fictional request and must only run on disposable data.
