---
status: todo
tags: [proxy, notification, refactor, misleading-name]
---
# Slow-call reporting lives in proxy and says "upstream"

## Goal
`internal/proxy/slow_upstream.go:9`, `internal/proxy/slow_upstream.go:66-82`, `internal/api/gpgsign.go:59`, `internal/api/gpgsign.go:83`: The changeset generalised the type's name to SlowCallNotifier (slow_upstream.go:77) because api.GPGSigner now reports slow gpg runs through it (api/gpgsign.go:59,83), but the type stays in package proxy and keeps proxy vocabulary around it: UpstreamCallContext, UpstreamNotifier, NotifySlowUpstream, the file slow_upstream.go, and docs that say 'slow upstream notification' (slow_upstream.go:9,55,66,70). The api package imports proxy only for this.

The changeset renamed SlowUpstream to SlowCallNotifier because api.GPGSigner reports slow gpg runs through it, but the "upstream" vocabulary stays in four batches: proxy's UpstreamCallContext, UpstreamNotifier, NotifySlowUpstream and the slow_upstream.go docs (b6); notification's SlowUpstreamNotifier, NotifySlowUpstream, slowUpstreamTitle and formatSlowUpstreamBody (b7, no finding there); config's UpstreamSlowThreshold/Always docs and SlowCallNotifier doc (b8); main.go's startNotifications doc (b8).

Found by unsmell run 20261210-210331 (b6-5, cross-6).

Also: the UpstreamCallContext doc lists its implementers (a requestCall or a senderCall) instead of the decision behind it; it goes with the move (unsmell run 20261211-025306, b8-11).

## Next
- move the slow-call reporting (UpstreamCallContext and its constructors, UpstreamNotifier, SlowCallNotifier) into its own package, e.g. internal/slowcall, with names that drop 'upstream' (slowcall.Context, slowcall.Notifier); the notifier method split stays with plan task czf2h
- One rename pass with b6-5's move: the slow-call types leave proxy (for example internal/slowcall with Context, Notifier, Reporter), notification's SlowUpstreamNotifier and its helpers follow the new names, and the config and main.go docs say "slow calls"; the YAML keys stay.
