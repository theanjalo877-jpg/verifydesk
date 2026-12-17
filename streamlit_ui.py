"""Streamlit page: embeds the VerifyDesk portal full width.

The portal is a fixed project asset. It talks to the FastAPI service that
app.py mounts at /api on the same origin, so every rule is enforced on the
server, never in this page or the browser.
"""
from base64 import b64encode
from pathlib import Path

import logging
import streamlit as st
from streamlit.components.v1 import declare_component
from verifydesk.bridge import dispatch
from verifydesk.runtime import backend

TITLE = "VerifyDesk supplier change verification portal"

st.set_page_config(page_title="VerifyDesk", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")
st.html(f"""
<style>
.stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"] {{ background: #f1f5f5 !important; color: #172c36 !important; }}
[data-testid="stMainBlockContainer"] {{ max-width: 100% !important; padding: 0 !important; }}
[data-testid="stVerticalBlock"] {{ gap: 0 !important; }}
[data-testid="stElementContainer"]:has(iframe[title$=".verifydesk_portal"]), [data-testid="stIframe"] {{ height: calc(100dvh - 41px) !important; min-height: 480px; }}
iframe[title$=".verifydesk_portal"] {{ display: block; width: 100% !important; height: calc(100dvh - 41px) !important; min-height: 480px; border: 0 !important; }}
[data-testid="stHeader"] {{ display: none !important; }}
</style>
""")


# Preserve bookmarked workspaces and deep links. The branded page launches this app.
st.html("""
<style>
a.aw-product, a.aw-product:visited {
  display:flex; justify-content:center; align-items:center; gap:8px;
  min-height:40px; padding:0 4px; background:#110e0c; color:#ffda97;
  text-decoration:none; font:500 clamp(12px,3.6vw,15px)/1.3 system-ui,sans-serif;
  border-bottom:1px solid #805f39;
}
a.aw-product:is(:hover,:focus-visible) {color:#fff3d9; background:#30231b}
a.aw-product:focus-visible {outline:2px solid #ffda97; outline-offset:-3px}
@media (prefers-reduced-motion:no-preference) {
  .aw-product span {animation:aw-unfold .65s ease-out}
  .aw-product b {transition:transform .25s ease}
  .aw-product:is(:hover,:focus-visible) b {transform:translate(2px,-2px)}
}
@keyframes aw-unfold {from{opacity:0; transform:translateY(5px)}}
</style>
<a class="aw-product" href="https://verifydesk.anjalowilson.com/" target="_blank" rel="noopener noreferrer">
  <span>verifydesk.anjalowilson.com</span><b aria-hidden="true">↗</b>
</a>
""")

assets = Path(__file__).parent
photo = b64encode((assets / "review-desk.webp").read_bytes()).decode("ascii")
page = (assets / "verifydesk.html").read_text(encoding="utf-8")
page = page.replace("url('review-desk.webp')", f"url('data:image/webp;base64,{photo}')", 1)

api = backend()
bridge = assets / "bridge"
client = (bridge / "client.js").read_text(encoding="utf-8")
page = page.replace("<head>", f"<head><script>{client}</script>", 1)
portal = declare_component("verifydesk_portal", path=str(bridge))


def respond():
    message = st.session_state["portal"]
    if message.get("init"):
        st.session_state.pop("reply", None)
        return
    try:
        result = dispatch(api, st.session_state, message["payload"])
    except Exception as exc:
        logging.error("Workspace action failed (%s)", type(exc).__name__)
        result = dict(status=503, mime="text/plain", content="")
    st.session_state["reply"] = dict(id=message["id"], **result)


portal(key="portal", page=None if st.session_state.get("reply") else page, reply=st.session_state.get("reply"), on_change=respond)
