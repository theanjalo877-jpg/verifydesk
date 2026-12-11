"""Standalone deployment: the portal at / and the API at /api.

    uvicorn verifydesk.server:app --host 0.0.0.0 --port 8000 --proxy-headers
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

from .api import create_api
from .config import ROOT

PORTAL = ROOT / "verifydesk.html"
PHOTO = ROOT / "review-desk.webp"


def portal_html() -> str:
    return PORTAL.read_text(encoding="utf-8")


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/api", create_api())

    @app.get("/", response_class=HTMLResponse)
    def portal():
        return HTMLResponse(portal_html(), headers={
            "X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                       "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'"})

    @app.get("/review-desk.webp")
    def photo():
        return Response(PHOTO.read_bytes(), media_type="image/webp", headers={"Cache-Control": "public, max-age=86400"})

    return app


app = create_app()
