"""Loopback TCP peer plus a shared secret, for a local lab.

jupyter-mcp-server 2.1.3 adds `_is_local_peer` in
`jupyter_mcp_server/server.py` and runs it after the Host check. The peer
test reads the ASGI client address (`request.client`, from `scope["client"]`)
and allows only `127.0.0.1` and `::1`. A failure is 421. This file does not
consult the Host header. It requires that peer and a bearer token.

`CodeSandboxTokenVerifier.verify_token` already compared the token with
`hmac.compare_digest`. Upstream applies that verifier only when a token is
configured, and only on `/api/connect` and `/api/stop`. This route always
requires the token. An empty `MCP_TOKEN` matches nothing.
"""

from __future__ import annotations

import hmac
import importlib.util
import os
import sys
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

# `_is_local_peer` allows this pair (server.py at tag v2.1.3).
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1"})
MARKER = "local-marker"
TOKEN_ENV = "MCP_TOKEN"
DEFAULT_TOKEN = "lab-local-token"


def expected_token() -> str:
    """Bearer secret. `MCP_TOKEN` when set, including empty; otherwise the lab default."""
    value = os.environ.get(TOKEN_ENV)
    if value is None:
        return DEFAULT_TOKEN
    return value


def _is_loopback_peer(request: Request) -> bool:
    """True when the TCP peer is the loopback pair. The Host header is not read."""
    client = request.scope["client"] if "client" in request.scope else None
    if not isinstance(client, (tuple, list)) or len(client) < 1:
        return False
    host = client[0]
    return isinstance(host, str) and host in LOOPBACK_PEERS


def _presented_bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or token == "":
        return None
    return token


def _token_matches(presented: str) -> bool:
    expected = expected_token()
    if expected == "":
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _unauthorized(description: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_token", "error_description": description},
        status_code=401,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def connect(request: Request) -> JSONResponse:
    """Return the marker for a loopback peer that presents the bearer token."""
    if not _is_loopback_peer(request):
        return JSONResponse(
            {"error": "Request must originate from localhost"},
            status_code=421,
        )
    presented = _presented_bearer(request)
    if presented is None:
        return _unauthorized("Authentication required")
    if not _token_matches(presented):
        return _unauthorized("Invalid token")
    return JSONResponse({"marker": MARKER})


def build_app() -> Starlette:
    """One management route guarded by the TCP peer and the bearer token."""
    return Starlette(routes=[Route("/api/connect", connect, methods=["GET"])])


def _load(filename: str, name: str):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _situation(peer: tuple[str, int], headers: dict[str, str]) -> str:
    host = headers.get("Host", "-")
    auth = headers.get("Authorization")
    if auth is None:
        token = "missing"
    elif auth == f"Bearer {expected_token()}":
        token = "ok"
    else:
        token = "wrong"
    return f"peer={peer[0]} Host={host} token={token}"


def demo() -> int:
    import logging
    import warnings

    warnings.filterwarnings(
        "ignore",
        message="Using `httpx` with `starlette.testclient` is deprecated",
    )
    logging.disable(logging.CRITICAL)
    try:
        from starlette.testclient import TestClient

        vulnerable = _load("vulnerable.py", "lab04_vulnerable_demo")
        fixed = sys.modules[__name__]
        print("=== Lab 04: Host header versus the TCP peer ===")
        print("payload: GET /api/connect returns an in-memory marker and does not open a socket")
        remote = ("203.0.113.5", 50000)
        loopback = ("127.0.0.1", 50000)
        local_host = {"Host": "localhost"}
        right = {"Host": "localhost", "Authorization": f"Bearer {expected_token()}"}
        wrong = {"Host": "localhost", "Authorization": "Bearer wrong-token"}
        other_host = {"Host": "attacker.example"}
        other_host_right = {
            "Host": "attacker.example",
            "Authorization": f"Bearer {expected_token()}",
        }
        failures = 0

        def run(module, label, peer, headers, expect_status, expect_marker):
            nonlocal failures
            with TestClient(module.build_app(), client=peer) as client:
                response = client.get("/api/connect", headers=headers)
            try:
                marker = response.json().get("marker")
            except ValueError:
                marker = None
            shown = marker if isinstance(marker, str) else "-"
            route = "GET /api/connect"
            print(
                f"{label:<12} {route:<16} {_situation(peer, headers):<54} "
                f"status={response.status_code:<3} marker={shown}"
            )
            if response.status_code != expect_status or marker != expect_marker:
                failures += 1
                print(
                    f"  expected status {expect_status} marker {expect_marker!r}, "
                    f"body={response.text!r}"
                )

        run(vulnerable, "vulnerable", remote, local_host, 200, MARKER)
        run(vulnerable, "vulnerable", remote, other_host, 421, None)
        run(fixed, "fixed", remote, right, 421, None)
        run(fixed, "fixed", loopback, local_host, 401, None)
        run(fixed, "fixed", loopback, wrong, 401, None)
        run(fixed, "fixed", loopback, right, 200, MARKER)
        run(fixed, "fixed", loopback, other_host_right, 200, MARKER)
        if failures:
            print(f"lab 04 demo failed: {failures} unexpected result(s)")
        return failures
    finally:
        logging.disable(logging.NOTSET)


if __name__ == "__main__":
    if "--demo" in sys.argv:
        sys.exit(demo())
    print(
        "usage: python3 labs/04-host-header-vs-peer/fixed.py --demo",
        file=sys.stderr,
    )
    sys.exit(2)
