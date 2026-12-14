---
status: todo
tags: [approval, web, security]
---
# Browser sessions are named, stored in SQLite, and revocable

## Goal
Part of T6v68w (ADR 0025). Every browser session, local ones included, is the
one kind ADR 0025 describes: named at login, stored in a SQLite database in the
state directory as a hash of its cookie, kept across restarts, and expired
after a configured idle time (a day by default). `sessions list` and
`sessions revoke <name>` manage them over the API socket with the master token.
Revoking closes the session's WebSockets at once. An answer given in the web UI
records the session's name in `by` and in the log line (ADR 0016). Done when
`login` gives a stored, named session and the in-memory `Auth.sessions` is gone.

## Decisions
- SQLite through `modernc.org/sqlite` (pure Go, no cgo). Schema migrations come
  from a library such as `pressly/goose`, not hand-rolled ones.
- The one-use login token stays as ADR 0006 has it, and carries the session's
  name.
