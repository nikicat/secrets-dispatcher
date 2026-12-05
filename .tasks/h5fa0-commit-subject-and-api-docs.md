---
status: todo
tags: [refactor, api]
---
# api has pass-throughs and docs that narrate

## Goal
Done when each item below is fixed as its "Fix" says.

- `internal/api/websocket.go:468-476` (pass-through). OnClientConnected and
  OnClientDisconnected (proxy.ClientObserver) each only call
  BroadcastClientConnected and BroadcastClientDisconnected. The Broadcast
  methods have no other callers outside tests.
  Fix: Put the broadcast bodies in OnClientConnected and OnClientDisconnected,
  and delete the Broadcast methods. The tests call the On methods.
- `internal/api/resolver.go:32-33` (narrating doc comment). Resolver.Approve's
  doc names no error (ErrNotFound, and Manager.ApproveGPGSign's errors for
  gpg_sign). It says the function "runs the real gpg binary to produce the
  signature", which is mechanism, the same sentence that b3-4 removes from
  ApproveAndAutoApprove.
  Fix: "Approves the pending request id. A gpg_sign request is approved with
  gpg's result, failure included. Errors with approval.ErrNotFound when no
  request with that id is pending."
- `internal/api/websocket.go` sendSnapshot, `internal/api/handlers.go`
  HandleAutoApproveList: the "a list encodes as [] not null" rule is written
  five times in two forms (`pendingRequests`/`historyEntries` and inline nil
  checks). Fix: Manager list methods that never return nil, or one `nonNil`
  helper in api.
- `internal/api/gpgsign_test.go` TestHandleGPGSignRequest_NoMatchingRuleStaysPending
  says its rule is "for a different invoker name", but rules match on exe and
  the httptest caller has none, so it repeats UnverifiableInvokerStaysPending.
  Fix: give the caller a different exe, or drop the test for the manager-level
  TestAutoApproveRule_CommSpoofDoesNotMatch/gpg_sign in internal/approval.

Found by the 2026-11-19 unsmell run (b3-8, x-9, b3-9, b3-11, b3-19), and the
2026-11-21 23:24 run (b4-20, x-16).
