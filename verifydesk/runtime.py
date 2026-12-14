"""Share one API and database between the ASGI mount and Streamlit sessions."""
from functools import lru_cache

import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from .api import create_api
from .config import load_settings


@lru_cache(maxsize=1)
def backend():
    try:
        url = st.secrets.get("DATABASE_URL")
    except StreamlitSecretNotFoundError:
        url = None
    return create_api(load_settings(url))
