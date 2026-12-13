---
status: todo
tags: [proxy, api, refactor, data-clump]
---
# The manager and the slow-call notifier travel together through proxy and api

## Goal
`internal/proxy/proxy.go:35-53`, `internal/proxy/proxy.go:60-72`, `internal/proxy/proxy.go:103-110`: The approval manager, the slow-call notifier and the chain reader travel together through three types. Factory holds approval, slowCalls and chains (proxy.go:60-65); Claim.Dial (proxy.go:105) unpacks them into New's approvalMgr argument and a Config{Local, SlowCallNotifier}; New repacks them into Proxy.local and handlerBase (proxy.go:44-52). The changeset renamed two of the fields on every hop.

The pair (approval Manager, SlowCallNotifier) is taken as parameters by proxy.NewFactory (proxy.go:70, b6) and api.NewGPGSigner (gpgsign.go:64, b3), both fed d.approvals and slowCalls by main.go:566 and :579 (b8). It is held as handlerBase{approval, slowCalls} in proxy and GPGSigner{manager, slowCalls} in api, and both use it for one job: decide a request, then run the call under the notifier with the call context cross-1 picks. cross-2's fix adds ServerConfig as a third carrier of the same pair.

Found by unsmell run 20261210-210331 (b6-7, cross-5).

## Next
- New takes one value for the process-wide part, the handlerBase minus its logger (approval and slowCalls), held whole by Factory and passed whole by Claim.Dial; Config keeps only Local, or goes away as New's third argument
- One value, for example proxy.Gate{Approvals *approval.Manager; SlowCalls SlowCallNotifier}, built once in main.go and held whole by Factory/handlerBase, GPGSigner and ServerConfig. It owns the decide-then-run step that cross-1's CallFor feeds.
