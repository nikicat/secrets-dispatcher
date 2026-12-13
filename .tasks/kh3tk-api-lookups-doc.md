---
status: todo
tags: [proxy, refactor, wrong-doc]
---
# apiLookups.Lookup has its contract on the type

## Goal
`internal/httpproxy/lookup.go:386`, `internal/httpproxy/lookup.go:412-414`, `internal/httpproxy/lookup.go:422`: The contract of apiLookups.Lookup (a failed lookup returns its arguments joined by spaces and is logged, an empty argument is not sent) sits on the type, while the exported method the changeset renamed (lookup.go:422) has none; "joined by spaces" is also lookupArgs.fallback's own doc, and "sent through a remote's handler" is mechanism.

Found by unsmell run 20261211-025306 (b3-4).

## Next
Lookup gets the doc "Returns the lookup's text for the values. Returns the values' fallback text when one is empty, without sending, or when the lookup fails, which it logs (ADR 0021)." The type doc becomes "An API's lookups, as one remote sends them (ADR 0021)."
