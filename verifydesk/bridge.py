"""In-process ASGI requests. The bearer token stays in the Python session."""
import asyncio
import base64

import httpx


async def _request(api, state, payload):
    method, path = payload["method"], payload["path"]
    if method not in ("GET", "POST") or not isinstance(path, str) or path.startswith(("/", ".")):
        raise ValueError("Invalid action")
    headers = {}
    if state.get("vd_token"):
        headers["Authorization"] = "Bearer " + state["vd_token"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="http://verifydesk") as client:
        response = await client.request(method, "/" + path, headers=headers, json=payload.get("body"))
    if response.status_code == 401 or path in ("auth/logout", "sandbox/reset"):
        state.pop("vd_token", None)
    if response.is_success and path in ("auth/login", "auth/demo"):
        result = response.json()
        state["vd_token"] = result.pop("token")
        content = httpx.Response(200, json=result).content
    else:
        content = response.content
    return dict(status=response.status_code, mime=response.headers.get("content-type"),
                content=base64.b64encode(content).decode("ascii"))


def dispatch(api, state, payload):
    return asyncio.run(_request(api, state, payload))
