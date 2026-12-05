---
status: todo
tags: [docs, adr, proxy]
---
# The passthrough and Chrome-dummy decisions are recorded nowhere

## Goal
Two proxy decisions are in no design doc:
- SearchItems (on the service and on a collection) and Unlock go upstream
  without a prompt while deny and ignore rules still apply
  (`caller.passthrough`, `Manager.Passthrough`), though ADR 0004 says every
  access is a separate request and ADR 0005, which Passthrough cites, does not
  cover this.
- Chrome dummy-schema writes are dropped without asking
  (`Manager.dropsChromeDummyWrite`), and nothing cites a reason.

Done when ADR 0004 (or a new ADR) records both, and the passthrough and
Chrome-dummy docs link to it. Overlaps T86dw6.

## Next
Ask the user for the reasons behind both decisions.

Part of Tpqk2f. Found by the 2026-11-21 23:24 unsmell run (b9-13).
