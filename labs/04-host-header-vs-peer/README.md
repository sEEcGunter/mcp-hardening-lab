# Lab 04 — Host header versus the TCP peer

Local copy of the bug class in [GHSA-f8rf-rcrx-h6r9](https://github.com/advisories/GHSA-f8rf-rcrx-h6r9) (`jupyter-mcp-server` `<2.1.3`, fixed in `2.1.3`, critical, CVE-2026-137189).

Lab 03 is the earlier bug, [GHSA-9x8x-crjq-g64h](https://github.com/advisories/GHSA-9x8x-crjq-g64h) (also CVE-2026-77359 and CVE-2026-77318). The 1.0.3 fix added `ManagementRouteSecurityMiddleware` so `/api/connect`, `/api/stop`, and `/api/healthz` run only when `request.url.hostname` is `localhost`, `127.0.0.1`, or `::1` (`_is_local_hostname` in `jupyter_mcp_server/server.py`, lines 110-111). Starlette builds that hostname from the client-sent Host header whenever the header is present. The advisory checks this on Starlette 1.6.0: the URL comes from the Host header when the header is syntactically valid, and from the bind address only when the header is absent or malformed. One request with `Host: localhost` passes that check from any TCP peer. No DNS change is required. This lab shows that incomplete check, then a request that bypasses it.

In `--mcp-token` mode, `/api/connect` and `/api/stop` still require a bearer token after the Host check, so the spoof alone reaches `/api/healthz`. The critical unauthenticated backend change is `--insecure-mcp-noauth`, where this check was the only gate. The vulnerable file here has no token, which is that mode. The advisory also notes the server still bound `0.0.0.0` by default.

## What is vulnerable

`vulnerable.py` is the hostname check on one Starlette route, `GET /api/connect`. The handler returns an in-memory marker when `request.url.hostname` is in `localhost`, `127.0.0.1`, and `::1` (comparison is case-insensitive, as upstream). Any other Host is 421 `Invalid Host header`. The TCP peer is not read, so a peer of `203.0.113.5` with `Host: localhost` gets the marker. `Host: attacker.example` is 421, which shows the check is running.

The body is `{"marker": "local-marker"}`. The handler stores nothing from the client and dials nothing. Upstream's `PUT /api/connect` replaced the Jupyter backend. This route only answers with the marker.

## What is fixed

Tag `v2.1.3` (commit `5db55d55`) adds `_is_local_peer` at `jupyter_mcp_server/server.py` lines 114-117 and calls it after the hostname check (lines 142-145). The peer test is `request.client.host` in `127.0.0.1` and `::1`. That value is the ASGI `scope["client"]` address. A failure is 421 `Request must originate from localhost`. The commit keeps the Host check. `CodeSandboxTokenVerifier.verify_token` already used `hmac.compare_digest` (lines 99-100). Upstream runs that verifier only when a token is configured, and only on `/api/connect` and `/api/stop`. `/api/healthz` stays open after the local checks.

`fixed.py` reads `request.scope["client"]` and allows only `127.0.0.1` and `::1`. It then requires `Authorization: Bearer` matching `MCP_TOKEN`, or the lab default `lab-local-token` when that variable is unset, compared with `hmac.compare_digest`. A non-loopback peer is 421 even when Host is `localhost` and the bearer is correct. A loopback peer with a missing bearer is 401 `Authentication required`. A wrong bearer is 401 `Invalid token`. An empty `MCP_TOKEN` matches nothing. This file does not read Host, so a loopback peer with `Host: attacker.example` and the right token is 200. Requiring the token on this single route is stricter than upstream `/api/healthz`. The peer pair is the literal upstream pair, not the whole `127.0.0.0/8`.

## Vulnerable versus fixed

| Build | Peer | Host | Token | Status | Marker |
| --- | --- | --- | --- | --- | --- |
| vulnerable | 203.0.113.5 | localhost | missing | 200 | local-marker |
| vulnerable | 203.0.113.5 | attacker.example | missing | 421 | - |
| fixed | 203.0.113.5 | localhost | ok | 421 | - |
| fixed | 127.0.0.1 | localhost | missing | 401 | - |
| fixed | 127.0.0.1 | localhost | wrong | 401 | - |
| fixed | 127.0.0.1 | localhost | ok | 200 | local-marker |
| fixed | 127.0.0.1 | attacker.example | ok | 200 | local-marker |

## Run

From the repository root:

```bash
python3 labs/04-host-header-vs-peer/fixed.py --demo
```

`make test` and `make demo` run the same check. Captured output:

```text
=== Lab 04: Host header versus the TCP peer ===
payload: GET /api/connect returns an in-memory marker and does not open a socket
vulnerable   GET /api/connect peer=203.0.113.5 Host=localhost token=missing          status=200 marker=local-marker
vulnerable   GET /api/connect peer=203.0.113.5 Host=attacker.example token=missing   status=421 marker=-
fixed        GET /api/connect peer=203.0.113.5 Host=localhost token=ok               status=421 marker=-
fixed        GET /api/connect peer=127.0.0.1 Host=localhost token=missing            status=401 marker=-
fixed        GET /api/connect peer=127.0.0.1 Host=localhost token=wrong              status=401 marker=-
fixed        GET /api/connect peer=127.0.0.1 Host=localhost token=ok                 status=200 marker=local-marker
fixed        GET /api/connect peer=127.0.0.1 Host=attacker.example token=ok          status=200 marker=local-marker
```

The demo sends those requests through Starlette's in-process client. It sets the peer address on the client and the Host header on the request. It does not bind a port, resolve a name, or open a socket.

## Legal and ethical use

Educational, local lab only. The route returns one in-memory marker and does nothing else. Do not use this against a system you are not authorized to test.
