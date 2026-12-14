"""FastAPI service. Mounted at /api by both the standalone server and the Streamlit host."""
from __future__ import annotations

import hmac
import logging
from dataclasses import replace
import threading
from datetime import timedelta, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from . import audit, export, services, triage
from .config import ROOT, Settings, load_settings
from .db import create_schema, drop_schema, make_engine, sessions as sessions_t, users as users_t, utcnow, write_transaction
from .security import LoginThrottle, new_token, token_hash, verify_password
from .seed import DEMO_USERS, seed_demo_request, seed_sandbox
from .uae import validate_trn, validate_uae_iban

SESSION_COOKIE, CSRF_COOKIE, CSRF_HEADER = "vd_session", "vd_csrf", "x-csrf-token"


class Unauthorized(services.ServiceError):
    status = 401


# --- request bodies ---------------------------------------------------------------

class LoginBody(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)


class DemoBody(BaseModel):
    key: str = Field(max_length=32)


class RequestBody(BaseModel):
    supplier_code: str = Field(max_length=32)
    sender_email: str = Field(max_length=254)
    proposed_iban: str = Field(max_length=64)
    message: str = Field(max_length=4000)


class ActionBody(BaseModel):
    note: str = Field(default="", max_length=1000)
    version: int | None = None
    attest: bool = False
    used_saved_contact: bool = False
    confirmed_suffix: str = Field(default="", max_length=8)


class NoteBody(BaseModel):
    note: str = Field(default="", max_length=1000)


class HoldBody(NoteBody):
    hold: bool


class ImportBody(BaseModel):
    csv: str = Field(max_length=2_000_000)


class SupplierBody(BaseModel):
    code: str
    name: str
    trn: str
    domain: str
    contact_name: str
    contact_phone: str
    contact_email: str
    iban: str


class UserBody(BaseModel):
    email: str
    name: str
    role: str
    password: str = Field(max_length=200)


class ActiveBody(BaseModel):
    active: bool


# --- application ----------------------------------------------------------------

def _aware(dt):
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def initialise(engine, settings: Settings) -> None:
    create_schema(engine)
    with write_transaction(engine) as conn:
        has_users = conn.execute(select(users_t.c.id).limit(1)).first()
        if has_users:
            return
        if settings.sandbox:
            seed_sandbox(conn, settings)
        elif settings.bootstrap_admin_email and settings.bootstrap_admin_password:
            services.create_user(conn, None, {"email": settings.bootstrap_admin_email, "name": "Administrator",
                                              "role": "admin", "password": settings.bootstrap_admin_password})


def storage_name(engine):
    if engine.dialect.name == "sqlite":
        return "Local Fallback"
    host = engine.url.host or ""
    return "Supabase PostgreSQL" if host.endswith((".supabase.co", ".supabase.com")) else "PostgreSQL"


def init_db(settings: Settings):
    """Bind the API to one initialised database for its entire lifetime."""
    engine = None
    try:
        engine = make_engine(settings.database_url)
        initialise(engine, settings)
        if engine.dialect.name == "postgresql":
            logger = logging.getLogger(__name__)
            logger.setLevel(logging.INFO)
            logger.info("Connected to %s", storage_name(engine))
        return engine, settings
    except (SQLAlchemyError, ImportError, ValueError, OverflowError) as exc:
        if engine is not None:
            engine.dispose()
        if not settings.database_url.startswith(("postgres:", "postgresql:", "postgresql+")):
            raise
        # Avoid logging SQL parameters or credentials from the connection URL.
        cause = getattr(exc, "orig", exc)
        message = str(cause).replace(settings.database_url, "[database URL]")
        try:
            password = make_url(settings.database_url).password
        except (SQLAlchemyError, ValueError):
            message = "Invalid PostgreSQL connection URL"
        else:
            if password:
                message = message.replace(password, "[redacted]")
        logging.getLogger(__name__).error("PostgreSQL startup failed (%s): %s", type(cause).__name__, message)
        if not settings.sandbox:
            raise

    logging.getLogger(__name__).warning("Using local SQLite sandbox until restart")
    directory = ROOT / "data"
    directory.mkdir(exist_ok=True)
    settings = replace(settings, database_url=f"sqlite:///{directory / 'verifydesk_local.db'}")
    engine = make_engine(settings.database_url)
    initialise(engine, settings)
    return engine, settings


def create_api(settings: Settings | None = None) -> FastAPI:
    engine, settings = init_db(settings or load_settings())
    throttle = LoginThrottle()
    reset_lock = threading.Lock()

    api = FastAPI(title="VerifyDesk API", version="3.0.0", docs_url="/docs" if settings.sandbox else None,
                  redoc_url=None, openapi_url="/openapi.json" if settings.sandbox else None)
    api.state.engine, api.state.settings = engine, settings

    @api.exception_handler(services.ServiceError)
    async def _service_error(_: Request, exc: services.ServiceError):
        return JSONResponse({"detail": exc.message}, status_code=exc.status)

    @api.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # --- session helpers ---

    def _secure(request: Request) -> bool:
        return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").startswith("https")

    def _issue(request: Request, user_row) -> JSONResponse:
        token, csrf = new_token(), new_token()
        now = utcnow()
        with write_transaction(engine) as conn:
            conn.execute(sessions_t.delete().where(sessions_t.c.expires_at < now))
            conn.execute(sessions_t.insert().values(token_hash=token_hash(token), user_id=user_row.id,
                                                    csrf_hash=token_hash(csrf), created_at=now,
                                                    expires_at=now + timedelta(hours=settings.session_hours)))
            audit.append(conn, actor=_actor(user_row), action="auth.signed_in", entity_type="user",
                         entity_ref=user_row.email, payload={"method": "demo" if user_row.demo_key and settings.sandbox else "password"})
        # The token is also returned in the body: embedded deployments (Streamlit Community Cloud
        # frames the app cross-site) often withhold SameSite cookies, so the portal sends it as a
        # Bearer header instead. A header is never attached by the browser on its own, so
        # Bearer-authenticated requests are not exposed to CSRF.
        response = JSONResponse({"user": services.user_dict(user_row), "csrf": csrf, "token": token,
                                 "expires_in": settings.session_hours * 3600})
        secure = _secure(request)
        max_age = settings.session_hours * 3600
        response.set_cookie(SESSION_COOKIE, token, max_age=max_age, httponly=True, samesite="strict", secure=secure, path="/")
        response.set_cookie(CSRF_COOKIE, csrf, max_age=max_age, httponly=False, samesite="strict", secure=secure, path="/")
        return response

    def _actor(row) -> dict:
        return {"id": row.id, "name": row.name, "role": row.role, "email": row.email}

    def _bearer(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        return auth[7:].strip() or None if auth[:7].lower() == "bearer " else None

    def _session_token(request: Request) -> str | None:
        return _bearer(request) or request.cookies.get(SESSION_COOKIE)

    def current_actor(request: Request) -> dict:
        bearer = _bearer(request)
        token = bearer or request.cookies.get(SESSION_COOKIE)
        if not token:
            raise Unauthorized("Sign in to continue.")
        with engine.connect() as conn:
            row = conn.execute(select(users_t, sessions_t.c.csrf_hash, sessions_t.c.expires_at)
                               .join(sessions_t, sessions_t.c.user_id == users_t.c.id)
                               .where(sessions_t.c.token_hash == token_hash(token))).first()
        if not row or _aware(row.expires_at) < utcnow() or not row.active:
            raise Unauthorized("Your session has ended. Sign in again.")
        if not bearer and request.method not in ("GET", "HEAD", "OPTIONS"):
            sent = request.headers.get(CSRF_HEADER, "")
            if not sent or not hmac.compare_digest(token_hash(sent), row.csrf_hash):
                raise services.Forbidden("Missing or invalid CSRF token.")
        return _actor(row)

    # --- public ---

    @api.get("/health")
    def health():
        with engine.connect() as conn:
            return {"ok": True, "mode": settings.mode, "frozen": services.frozen(conn), "database": engine.dialect.name}

    @api.get("/config")
    def config():
        return {"storage": storage_name(engine), "mode": settings.mode, "sandbox": settings.sandbox, "ai_triage": settings.ai_triage,
                "require_independent_verifier": settings.require_independent_verifier,
                "demo_users": [{"key": k, "name": n, "role": r} for k, n, r, _ in DEMO_USERS] if settings.sandbox else []}

    @api.get("/validate/iban")
    def check_iban(value: str = ""):
        return validate_uae_iban(value[:64]).as_dict()

    @api.get("/validate/trn")
    def check_trn(value: str = ""):
        return validate_trn(value[:32])

    @api.post("/auth/login")
    def login(body: LoginBody, request: Request):
        key = body.email.strip().lower()
        if throttle.blocked(key):
            return JSONResponse({"detail": "Too many failed attempts. Try again in 15 minutes."}, status_code=429)
        with engine.connect() as conn:
            row = conn.execute(select(users_t).where(users_t.c.email == key)).first()
        if not row or not row.active or not verify_password(body.password, row.password_hash):
            throttle.fail(key)
            raise Unauthorized("E-mail or password is incorrect.")
        throttle.clear(key)
        return _issue(request, row)

    @api.post("/auth/demo")
    def demo_login(body: DemoBody, request: Request):
        if not settings.sandbox:
            raise services.NotFound("Not available.")
        with engine.connect() as conn:
            row = conn.execute(select(users_t).where(users_t.c.demo_key == body.key)).first()
        if not row:
            raise services.NotFound("Unknown demo user.")
        return _issue(request, row)

    @api.post("/auth/logout")
    def logout(request: Request, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            conn.execute(sessions_t.delete().where(sessions_t.c.token_hash == token_hash(_session_token(request) or "")))
        response = JSONResponse({"ok": True})
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return response

    @api.get("/auth/me")
    def me(request: Request, actor: dict = Depends(current_actor)):
        return {"user": actor, "csrf_cookie": CSRF_COOKIE}

    # --- requests ---

    @api.get("/metrics")
    def get_metrics(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.metrics(conn)

    @api.get("/requests")
    def list_requests(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.list_requests(conn, actor, settings)

    @api.get("/requests/{ref}")
    def get_request(ref: str, actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.get_request(conn, ref, actor, settings)

    @api.post("/triage/preview")
    def triage_preview(body: RequestBody, actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.preview_triage(conn, supplier_code=body.supplier_code, sender_email=body.sender_email,
                                           iban=body.proposed_iban, message=body.message)

    @api.post("/requests", status_code=201)
    def create_request(body: RequestBody, actor: dict = Depends(current_actor)):
        ai_text = None
        if settings.ai_triage and actor["role"] == "maker":
            with engine.connect() as conn:
                name = services._supplier_row(conn, code=body.supplier_code).name
            ai_text = triage.ai_summary(body.message, name)  # network call kept outside the write lock
        with write_transaction(engine) as conn:
            return services.create_request(conn, actor, body.model_dump(), ai_text=ai_text)

    def _action(fn):
        def run(ref: str, body: ActionBody, actor: dict = Depends(current_actor)):
            with write_transaction(engine) as conn:
                return fn(conn, actor, ref, body.model_dump(), settings)
        run.__name__ = fn.__name__
        return run

    api.post("/requests/{ref}/verify")(_action(services.record_callback))
    api.post("/requests/{ref}/callback-failed")(_action(services.callback_failed))
    api.post("/requests/{ref}/approve")(_action(services.approve))
    api.post("/requests/{ref}/reject")(_action(services.reject))

    # --- suppliers ---

    @api.get("/suppliers")
    def suppliers(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.list_suppliers(conn)

    @api.get("/suppliers/{code}/history")
    def history(code: str, actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.supplier_history(conn, code)

    @api.post("/suppliers", status_code=201)
    def add_supplier(body: SupplierBody, actor: dict = Depends(current_actor)):
        services._require_role(actor, "admin")
        with write_transaction(engine) as conn:
            return services.add_supplier(conn, actor, body.model_dump(), source="manual_onboarding")

    @api.post("/suppliers/import")
    def import_suppliers(body: ImportBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.import_suppliers(conn, actor, body.csv)

    @api.post("/suppliers/{code}/hold")
    def hold(code: str, body: HoldBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.set_payment_hold(conn, actor, code, body.model_dump())

    @api.post("/suppliers/{code}/rollback")
    def rollback(code: str, body: NoteBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.rollback_supplier(conn, actor, code, body.model_dump())

    # --- audit and exports ---

    @api.get("/audit")
    def audit_log(limit: int = 200, actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            rows = conn.execute(select(audit.audit_events).order_by(audit.audit_events.c.seq.desc()).limit(min(max(limit, 1), 1000)))
            return [audit.row_to_event(r) for r in rows]

    @api.get("/audit/verify")
    def audit_verify(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return audit.verify_chain(conn)

    @api.get("/export/json")
    def export_json(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            bundle = export.build_bundle(conn, actor, settings)
        with write_transaction(engine) as conn:
            audit.append(conn, actor=actor, action="export.json", entity_type="system", entity_ref="export",
                         payload={"bundle_sha256": bundle["bundle_sha256"]})
        return JSONResponse(bundle, headers={"Content-Disposition": 'attachment; filename="verifydesk-compliance.json"'})

    @api.get("/export/pdf")
    def export_pdf(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            pdf = export.build_pdf(conn, actor, settings)
        with write_transaction(engine) as conn:
            audit.append(conn, actor=actor, action="export.pdf", entity_type="system", entity_ref="export", payload={})
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="verifydesk-compliance-report.pdf"'})

    # --- admin ---

    @api.post("/admin/freeze")
    def freeze(body: NoteBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.freeze_all(conn, actor, body.model_dump())

    @api.post("/admin/unfreeze")
    def unfreeze(body: NoteBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.lift_freeze(conn, actor, body.model_dump())

    @api.get("/admin/users")
    def users(actor: dict = Depends(current_actor)):
        with engine.connect() as conn:
            return services.list_users(conn, actor)

    @api.post("/admin/users", status_code=201)
    def add_user(body: UserBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.create_user(conn, actor, body.model_dump())

    @api.post("/admin/users/{user_id}/active")
    def user_active(user_id: int, body: ActiveBody, actor: dict = Depends(current_actor)):
        with write_transaction(engine) as conn:
            return services.set_user_active(conn, actor, user_id, body.active)

    @api.post("/sandbox/demo-request", status_code=201)
    def sandbox_demo_request(actor: dict = Depends(current_actor)):
        """Sandbox only: a fresh Atlas request logged by Lina, so the guided demo always has step 1 to do."""
        if not settings.sandbox:
            raise services.NotFound("Not available.")
        with write_transaction(engine) as conn:
            return seed_demo_request(conn)

    @api.post("/sandbox/reset")
    def sandbox_reset(actor: dict = Depends(current_actor)):
        if not settings.sandbox:
            raise services.NotFound("Not available.")
        with reset_lock:
            drop_schema(engine)
            initialise(engine, settings)
        response = JSONResponse({"ok": True})
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return response

    return api
