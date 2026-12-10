"""ASGI entry for Unifi MCP Read.
Auth: Authorization: Bearer <MCP_API_KEY>, raw token (same scheme as the ITGlue MCP), constant-time compare.
/healthz is open (GET -> 200 "ok"). Everything else requires the Bearer, else 401.
"""
import hmac
from starlette.responses import JSONResponse, PlainTextResponse
import server
from server import mcp

_inner = mcp.http_app(path="/mcp", stateless_http=True)


def _authorized(auth: str) -> bool:
    key = server.MCP_API_KEY
    if not key or not auth.startswith("Bearer "):
        return False
    return hmac.compare_digest(auth[7:].strip().encode(), key.encode())


async def app(scope, receive, send):
    if scope["type"] == "http":
        if scope.get("path", "") == "/healthz":
            return await PlainTextResponse("ok")(scope, receive, send)
        hdrs = {k.decode().lower(): v.decode(errors="replace") for k, v in scope["headers"]}
        if not _authorized(hdrs.get("authorization", "")):
            return await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
    await _inner(scope, receive, send)
