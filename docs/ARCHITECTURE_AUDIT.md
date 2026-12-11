# VerifyDesk — Architectural audit (Part A report)

Audited snapshot: `f58fa15` (six files: `app.py`, `verifydesk.html`, `requirements.txt`,
`review-desk.webp`, `README.md`, `.devcontainer/devcontainer.json`).
Audit date: 11 December 2026.

The snapshot is an honest, well-labelled browser demo. Every control it shows is
enforced only by JavaScript that the visitor controls, so none of them would
survive contact with a real attacker or a real auditor. The table below lists each
mock component, why it is a loophole in a production setting, and how this
release closes it.

## 1. Loopholes found

| # | Where | What the snapshot does | Why it fails in production | Closed by |
|---|---|---|---|---|
| L1 | `verifydesk.html` — `let requests=seed()` | All suppliers, requests and events live in a JS array; a refresh calls `seed()` again | No durability, no shared record, nothing to audit next week | Pillar 2: relational tables (`suppliers_master`, `bank_change_requests`, `audit_events`, `users`, `sessions`) via SQLAlchemy; SQLite locally, PostgreSQL/Supabase through `DATABASE_URL` |
| L2 | `<select id="role">` and `transition(r, action, who, …)` | The person clicking chooses `who`; `who` is just the string `'alex'` or `'sam'` | Anyone can be both maker and checker by changing a dropdown — the maker-checker control is cosmetic | Pillar 1: server sessions (HttpOnly, SameSite=Strict cookie + CSRF double-submit); the actor is taken from the session, never from the request body |
| L3 | `if(who!=='sam' \|\| … r.verifier===who)` | Separation of duties is checked in the browser against hard-coded names | Editable in DevTools; tied to two names, not to roles | Pillar 1: `services.approve()` refuses with **403** when the approver initiated *or* verified the request, and with 403 when the role is not `checker` — enforced server-side inside the same DB transaction |
| L4 | `transition()` `reject` branch | Any role may reject; no role check at all | A compromised account can silently kill legitimate changes | Reject is limited to maker/checker/admin with a mandatory note, and is hash-chained |
| L5 | `suppliers` constant | Supplier master is hard-coded in source; "trusted contact" is a string | The trusted contact can't be governed; there is no onboarding | `suppliers_master` table, CSV/ERP import (admin only, validated, audited), callback contact locked centrally |
| L6 | `ending: '6150'`, `pattern="[0-9]{4}"` | Bank details are a 4-digit fictional "ending" | Cannot detect a mistyped or malformed account; can't spot one account reused across suppliers | Pillar 3: full 23-character UAE IBAN (ISO 13616 MOD-97), CBUAE bank-code lookup, duplicate-IBAN detection across unrelated suppliers |
| L7 | `/^[a-z0-9._+-]+@[a-z0-9-]+\.example$/` | Only `.example` addresses are accepted | Real lookalike domains (`atIas-parts.ae`, `atlas-parts.co`) are never tested | Pillar 3: real address validation plus Levenshtein / homoglyph lookalike detection against the master domain, and a free-mail flag |
| L8 | `flags(r)` | Three fixed prompts; "urgent" is a checkbox the requester ticks | Urgency and pressure language in the actual message are ignored | Pillar 3: triage engine reads the message (urgency, secrecy, channel-change, new-number, invoice-pretext signals) and produces a scored, advisory briefing; optional AI summary is off by default and can never change a status |
| L9 | `events:[…]` array, `Export demo evidence` | Activity log is a mutable array; export is whatever the browser holds | Entries can be edited, deleted or reordered before export — not evidence | Pillar 2: append-only `audit_events` (DB triggers block UPDATE/DELETE) with SHA-256 chain `prev_hash → event_hash`; `/api/audit/verify` recomputes the chain; JSON + executive PDF export carry the chain head |
| L10 | No concurrency model | Two tabs can approve the same request | Double decisions, lost updates | Optimistic `version` column on requests and suppliers + serialised audit append (SQLite `BEGIN IMMEDIATE`, PostgreSQL advisory lock); losers get **409** |
| L11 | No incident path | Nothing happens if a mailbox is compromised | No way to stop a bad change already in flight | Admin **kill-switch** (freeze every pending change, **423** on further workflow actions), per-supplier payment hold, rollback to last verified IBAN, incident export |
| L12 | `app.py` embeds HTML in an iframe | Streamlit is only a static host | No server to enforce anything | `app.py` now defines `st.App(...)` with the FastAPI service mounted at `/api`; the same service runs standalone under uvicorn |
| L13 | `.devcontainer/devcontainer.json` | `streamlit run … --server.enableCORS false --server.enableXsrfProtection false`; Python **3.11** image; extra unpinned `pip install streamlit` | Disables cross-origin and XSRF protection; version drift from README's 3.12 | Flags removed, image moved to Python 3.12, unpinned install removed, `requirements.txt` is the single source |
| L14 | `requirements.txt` | Only `streamlit==1.67.0` | No server dependencies, no test tooling | Pinned runtime requirements + `requirements-dev.txt` for pytest |
| L15 | Tests | None | Nothing proves the controls hold | `pytest` suite: IBAN/TRN validation, maker-checker bypass attempts (403), concurrency races (409), kill-switch (423), audit-chain tamper detection |

## 2. Things the snapshot already did well (kept)

* Honest labelling of simulated behaviour and limitations.
* The process itself: compare → independent callback → second approver.
* HTML escaping helper before inserting values (kept in the new portal).
* Reduced-motion support and pause control.
* The dark teal / navy and mint identity and `review-desk.webp`.

## 3. Residual risks after this release (stated plainly)

These are **not** solved by this release and must not be claimed:

* **No MFA yet.** Sessions are password-based. TOTP/WebAuthn and SSO (Entra ID / Google Workspace) are the next step before any client go-live.
* **Login throttling is per process.** A multi-instance deployment needs a shared limiter (e.g. Redis or the API gateway).
* **Tamper-*evident*, not tamper-*proof*.** A database superuser can drop the triggers and rewrite the whole chain. Mitigation: ship the chain head to an external, write-once location (daily signed export to object storage with retention lock).
* **Bank-code table must be confirmed.** The CBUAE bank-identifier list in `verifydesk/uae.py` is a reference mapping; confirm it against the current CBUAE publication before go-live. Unknown codes raise a warning, never a silent pass.
* **TRN has no public checksum.** Only the 15-digit `100…` format is checked; authenticity requires the FTA TRN verification service.
* **No bank, payment or e-mail integration.** Approval updates the supplier master inside VerifyDesk only; it never releases a payment.
* **Sandbox data on Streamlit Community Cloud is ephemeral.** The container filesystem resets; this is acceptable for the visitor sandbox and unacceptable for production.
* **Independent penetration test not yet performed.**
