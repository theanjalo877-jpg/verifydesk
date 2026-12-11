"""Streamlit page: embeds the VerifyDesk portal full width.

The portal is a fixed project asset. It talks to the FastAPI service that
app.py mounts at /api on the same origin, so every rule is enforced on the
server, never in this page or the browser.
"""
from base64 import b64encode
from pathlib import Path

import streamlit as st

TITLE = "VerifyDesk supplier change verification portal"

st.set_page_config(page_title="VerifyDesk", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")
st.html(f"""
<style>
.stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"] {{ background: #f1f5f5 !important; color: #172c36 !important; }}
[data-testid="stMainBlockContainer"] {{ max-width: 100% !important; padding: 0 !important; }}
[data-testid="stVerticalBlock"] {{ gap: 0 !important; }}
[data-testid="stElementContainer"]:has(iframe[title="{TITLE}"]), [data-testid="stIframe"] {{ height: 100dvh !important; min-height: 480px; }}
iframe[title="{TITLE}"] {{ display: block; width: 100% !important; height: 100dvh !important; min-height: 480px; border: 0 !important; }}
[data-testid="stHeader"] {{ display: none !important; }}
</style>
""")

assets = Path(__file__).parent
photo = b64encode((assets / "review-desk.webp").read_bytes()).decode("ascii")
page = (assets / "verifydesk.html").read_text(encoding="utf-8")
page = page.replace("url('review-desk.webp')", f"url('data:image/webp;base64,{photo}')", 1)
st.iframe(page, height=1100, alt=TITLE)
