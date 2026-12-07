"""A non-loopback peer with Host: localhost passes the vulnerable check only.

The client is in-process. The peer address is the TestClient `client`
argument. No name is resolved and no socket is opened.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient

REMOTE = ("203.0.113.5", 50000)
LOOPBACK = ("127.0.0.1", 50000)
IPV6_LOOPBACK = ("::1", 50000)


def _get(module, peer, headers):
    with TestClient(module.build_app(), client=peer) as client:
        response = client.get("/api/connect", headers=headers)
        return response.status_code, response.json(), response.request.headers.get("host")


def _bearer(host_lab, token: str) -> dict[str, str]:
    return {"Host": "localhost", "Authorization": f"Bearer {token}"}


def test_vulnerable_accepts_non_loopback_peer_sending_host_localhost(host_lab):
    status, body, host = _get(host_lab.vuln, REMOTE, {"Host": "localhost"})
    assert host == "localhost"
    assert status == 200
    assert body["marker"] == host_lab.vuln.MARKER


@pytest.mark.parametrize("host_header", ["127.0.0.1", "LOCALHOST"])
def test_vulnerable_accepts_other_local_host_spellings_from_a_remote_peer(
    host_lab, host_header
):
    status, body, host = _get(host_lab.vuln, REMOTE, {"Host": host_header})
    assert host.split(":")[0].lower() in {"127.0.0.1", "localhost"}
    assert status == 200
    assert body["marker"] == "local-marker"


def test_vulnerable_rejects_a_host_that_does_not_look_local(host_lab):
    status, body, host = _get(host_lab.vuln, REMOTE, {"Host": "attacker.example"})
    assert host == "attacker.example"
    assert status == 421
    assert body == {"error": "Invalid Host header"}
    assert "marker" not in body


def test_vulnerable_ignores_a_wrong_bearer_token(host_lab):
    status, body, _ = _get(host_lab.vuln, REMOTE, _bearer(host_lab, "wrong-token"))
    assert status == 200
    assert body["marker"] == "local-marker"


def test_fixed_rejects_non_loopback_peer_even_with_host_localhost(host_lab):
    status, body, host = _get(
        host_lab.fix, REMOTE, _bearer(host_lab, host_lab.fix.expected_token())
    )
    assert host == "localhost"
    assert status == 421
    assert body == {"error": "Request must originate from localhost"}
    assert "marker" not in body


def test_fixed_rejects_missing_token(host_lab):
    status, body, _ = _get(host_lab.fix, LOOPBACK, {"Host": "localhost"})
    assert status == 401
    assert body["error"] == "invalid_token"
    assert body["error_description"] == "Authentication required"
    assert "marker" not in body


def test_fixed_rejects_wrong_token(host_lab):
    status, body, _ = _get(host_lab.fix, LOOPBACK, _bearer(host_lab, "wrong-token"))
    assert status == 401
    assert body["error_description"] == "Invalid token"
    assert "marker" not in body


def test_fixed_accepts_loopback_and_right_token(host_lab):
    status, body, host = _get(
        host_lab.fix, LOOPBACK, _bearer(host_lab, host_lab.fix.expected_token())
    )
    assert host == "localhost"
    assert status == 200
    assert body == {"marker": "local-marker"}


def test_fixed_accepts_loopback_and_right_token_with_a_non_local_host(host_lab):
    """The fixed route does not consult Host. The peer and the token decide."""
    status, body, host = _get(
        host_lab.fix,
        LOOPBACK,
        {
            "Host": "attacker.example",
            "Authorization": f"Bearer {host_lab.fix.expected_token()}",
        },
    )
    assert host == "attacker.example"
    assert status == 200
    assert body["marker"] == "local-marker"


def test_fixed_accepts_ipv6_loopback_and_right_token(host_lab):
    status, body, _ = _get(
        host_lab.fix, IPV6_LOOPBACK, _bearer(host_lab, host_lab.fix.expected_token())
    )
    assert status == 200
    assert body["marker"] == "local-marker"


def test_fixed_rejects_other_addresses_in_127_8(host_lab):
    status, body, _ = _get(
        host_lab.fix, ("127.0.0.2", 50000), _bearer(host_lab, host_lab.fix.expected_token())
    )
    assert status == 421
    assert "marker" not in body


def test_empty_configured_token_matches_nothing(host_lab, monkeypatch):
    monkeypatch.setenv(host_lab.fix.TOKEN_ENV, "")
    assert host_lab.fix.expected_token() == ""
    status, body, _ = _get(
        host_lab.fix, LOOPBACK, _bearer(host_lab, host_lab.fix.DEFAULT_TOKEN)
    )
    assert status == 401
    assert body["error_description"] == "Invalid token"
    assert "marker" not in body


def test_token_defaults_when_env_is_unset(host_lab, monkeypatch):
    monkeypatch.delenv(host_lab.fix.TOKEN_ENV, raising=False)
    assert host_lab.fix.expected_token() == host_lab.fix.DEFAULT_TOKEN == "lab-local-token"


def test_guards_read_the_documented_value(host_lab):
    vulnerable = Path(host_lab.vuln.__file__).read_text(encoding="utf-8")
    fixed = Path(host_lab.fix.__file__).read_text(encoding="utf-8")
    assert "request.url.hostname" in vulnerable
    assert 'scope["client"]' not in vulnerable
    assert 'request.scope["client"]' in fixed
    assert "hmac.compare_digest" in fixed
    assert "url.hostname" not in fixed
    assert host_lab.vuln.MARKER == host_lab.fix.MARKER == "local-marker"
    assert host_lab.fix.LOOPBACK_PEERS == frozenset({"127.0.0.1", "::1"})


def test_handlers_do_not_import_a_client(host_lab):
    for module in (host_lab.vuln, host_lab.fix):
        source = Path(module.__file__).read_text(encoding="utf-8")
        for banned in (
            "import socket",
            "import httpx",
            "import urllib",
            "import requests",
            "import aiohttp",
            "curl",
            "wget",
        ):
            assert banned not in source
