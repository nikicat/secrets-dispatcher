---
status: todo
tags: [approval, web, security]
---
# Approve from a remote device

## Goal
The dispatcher runs on the host with the secrets, requests arrive from other
hosts (ADR 0003, ADR 0011, ADR 0014), and the user approves from a phone's
browser or another remote surface. Done when ADR 0025 is accepted and the first
surface works end to end.

## Decisions
- A device uses the same web UI, on a separate HTTPS listener on a tailnet
  address; enrolment is a QR code of a one-use login URL; a passkey only logs a
  known device back in; idle sessions expire after a configurable day; the listener is off by default,
  so no `local_only` list; Web Push
  through a service worker. See ADR 0025.

## Next
- Settle ADR 0025's two open questions: the certificate's source, and sharing
  enrolment with Tr1wkt.
- Then the first step: the device listener, QR enrolment and device sessions
  (named, listed, revocable).

## Related
- Tr1wkt: cryptographic pairing of remote clients; may share the pairing flow.
