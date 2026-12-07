"""Incomplete local-only check for a local lab.

Do not deploy this. `fixed.py` is the paired build.

GHSA-f8rf-rcrx-h6r9: the fix for GHSA-9x8x-crjq-g64h allows the management
routes when `request.url.hostname` is `localhost`, `127.0.0.1`, or `::1`.
Starlette fills that hostname from the client-sent Host header whenever
the header is present. A request with `Host: localhost` passes from any
TCP peer. This file re-implements that check on one in-memory route.
The handler returns a marker. It does not open a connection.
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

# `_is_local_hostname` in jupyter_mcp_server/server.py (the pre-2.1.3 check).
LOCAL_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})
MARKER = "local-marker"


def _is_local_hostname(hostname: str | None) -> bool:
    return bool(hostname and hostname.lower() in LOCAL_HOSTNAMES)


async def connect(request: Request) -> JSONResponse:
    """Return the marker when the parsed Host looks local.

    That is the incomplete check. `request.url.hostname` comes from the
    Host header. The TCP peer is not read.
    """
    if not _is_local_hostname(request.url.hostname):
        return JSONResponse({"error": "Invalid Host header"}, status_code=421)
    return JSONResponse({"marker": MARKER})


def build_app() -> Starlette:
    """One management route guarded by the parsed Host."""
    return Starlette(routes=[Route("/api/connect", connect, methods=["GET"])])
