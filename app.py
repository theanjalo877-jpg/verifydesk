"""VerifyDesk entry point for `streamlit run app.py`.

Streamlit serves the portal page and, on the same origin, the FastAPI
verification service at /api: sessions, maker-checker rules, the audit
chain and exports all run server-side.

For a standalone web deployment without Streamlit, use:
    uvicorn verifydesk.server:app --host 0.0.0.0 --port 8000 --proxy-headers
"""
import streamlit as st
from starlette.routing import Mount
from streamlit.errors import StreamlitSecretNotFoundError

from verifydesk.api import create_api
from verifydesk.config import load_settings

# Read secrets before building the ASGI routes, before the first UI session.
try:
    database_url = st.secrets.get("DATABASE_URL")
except StreamlitSecretNotFoundError:
    database_url = None

app = st.App("streamlit_ui.py", routes=[Mount("/api", app=create_api(load_settings(database_url)))])
