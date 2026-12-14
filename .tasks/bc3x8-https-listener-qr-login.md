---
status: todo
deps: [Tksw0g]
tags: [approval, web, security]
---
# The web UI listens on an HTTPS address, and `login --remote` prints a QR code

## Goal
Part of T6v68w (ADR 0025). When the config names an address and the files of a
certificate and key, the daemon serves the same router there over HTTPS, and
the session cookie it sets there is `Secure`. `login --remote <name>` prints a
QR code of a one-use login URL on that address. The certificate is re-read when
its file changes, so a `tailscale cert` renewal needs no restart. The docs say
not to log in a browser that runs on a requesting host (ADR 0011). Done when a
phone on the tailnet scans the code and answers a request.

## Decisions
- The address is the admin's choice. The dispatcher does not check whether it
  is public.
