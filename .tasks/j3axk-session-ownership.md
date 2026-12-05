---
status: todo
tags: [security, proxy]
---
# A client can close or use another client's session

## Goal
A client's Session.Close closes any client session path it names, without
checking that the caller opened it; `SessionManager.ForClient` and
`ForUpstream` (`internal/proxy/session.go`) do not check ownership either.

Done when SessionManager records the sender that opened each client session,
and Close, ForClient and ForUpstream refuse another sender's session with
AccessDenied.

Part of Tv45jy. Found by the review of the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`)'s fixes (p-bugs review).
