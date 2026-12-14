---
status: todo
deps: [Tksw0g, Tbc3x8, Tztpyr, T0j69s]
tags: [approval, web, security]
---
# Approve from a browser on another host

## Goal
The dispatcher runs on the host with the secrets, and the user approves from
the web UI opened on another host, such as a phone. Done when ADR 0025's
decisions all work end to end.

## Decisions
- ADR 0025, amended 2026-12-15: one web UI with no modes, one kind of browser
  session for local and remote browsers (named, stored in SQLite, revocable),
  an HTTPS listener on an address the admin names, and a QR code of the login
  URL for another host. The per-device scope (`serve.devices[].approves`) went
  with the "device" framing.

## State
An umbrella. Tksw0g (stored sessions) comes first, and Tbc3x8 (HTTPS listener
and QR login) builds on it. Tztpyr (passkey re-login) and T0j69s (Web Push)
follow Tbc3x8.

## Related
- Tr1wkt: pairing of requesting clients; not designed yet, and may share code
  with the QR login of Tbc3x8.
