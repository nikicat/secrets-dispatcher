---
status: doing
deps: [Tksw0g]
tags: [approval, web, security]
---
# The web UI listens on an HTTPS address, and `login --remote` prints a QR code

## Goal
Part of T6v68w (ADR 0025). When the config names an address and the files of a
certificate and key, the daemon serves the browser routes there over HTTPS, and
the session cookie it sets there is `Secure`. `login --remote <name>` prints a
QR code of a one-use login URL on that address. The docs say
not to log in a browser that runs on a requesting host (ADR 0011). Done when a
phone on the tailnet scans the code and answers a request.

## Decisions
- The address is the admin's choice. The dispatcher does not check whether it
  is public.
- The HTTPS listener serves only the browser routes: no gpg-sign submission
  and no master-token session routes (list, revoke).
- `login --remote` asks the running daemon for the URL (`https_url` in
  `GET /api/v1/status`), which the daemon builds from its certificate's first
  DNS name and the port it listens on. The CLI never reads the certificate or
  its key.

## State
Implemented and tested (unit, `make check`, e2e), uncommitted: `serve.https`
config (the certificate is read once at start; a renewal needs a restart),
the browser-only router on the HTTPS
listener, `Secure` cookie over TLS, `login --remote` with a terminal QR code.
The tailnet is headscale (`ts.zxczxc.org`), which has no cert domains, so
`tailscale cert` cannot issue one; the certificate must come from elsewhere.

## Next
Pick the certificate source for the HTTPS listener (one the phone trusts), set
`serve.https` in the live config, restart, scan `login --remote phone` and
answer a request from the phone.
