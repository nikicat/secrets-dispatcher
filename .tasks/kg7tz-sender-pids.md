---
status: todo
tags: [refactor, sender, proxy]
---
# sender.Info.PID holds two kinds of PID

## Goal
`SenderInfoResolver.Resolve` (`internal/proxy/senderinfo.go`) says it returns
"what the bus reports about the sender", but on a local bus with a /proc
chain it replaces `info.PID` with the invoker's PID. `sender.Info.PID`'s doc
says it is the invoker's, which is false on a forwarded bus or when /proc has
no chain. Separately, Resolve leaves a field at its zero value when the bus
query fails, and only UID (a pointer) can say "not resolved".

Done when `sender.Info` keeps the connection's PID and the invoker separately
(for example ConnectionPID plus an optional Invoker{PID, Name}), so the
process matchers and the UI read the one they mean; the fields a query can
fail to fill are optional in their types, and Resolve's doc no longer explains
partial results.

Part of Tpqk2f. Found by the 2026-11-21 23:24 unsmell run (rc3-d-20).
