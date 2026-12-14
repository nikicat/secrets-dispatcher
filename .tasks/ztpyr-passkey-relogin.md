---
status: todo
deps: [Tbc3x8]
tags: [approval, web, security]
---
# A passkey logs an expired browser session back in

## Goal
Part of T6v68w (ADR 0025). At login the browser may register a passkey, and
the dispatcher stores its public key with the session's name. When the session
has expired, the passkey starts a new session under that name without a new QR
code. A passkey never approves a request by itself.
