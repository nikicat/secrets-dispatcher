---
status: todo
deps: [T5bh87]
tags: [approval, refactor]
---
# A request and its record are named from their use

## Goal
Today's names invert what their uses say:

- `RequestInfo{SenderInfo, Payload}` is what every edge (D-Bus proxy, SSH agent,
  HTTP proxy) hands the Manager. Rules match it, so it is the request itself.
- `Request{ID, RequestInfo, CreatedAt}` is the Manager's record of a request.
  Its constructor is already `newRecord`, and the API calls it `RequestRecord`.
- `Payload` is the per-kind half. "Info" in `RequestInfo`, `SenderInfo` and
  `GPGSignInfo` says nothing.

Target:

```go
type Request struct {
	Sender Sender
	RequestInfo // the per-kind interface, embedded: req.Operation(), req.Action()
}
type Record struct { ID RequestID; Request; CreatedAt time.Time }
```

The sender stays apart from the per-kind half. It is the same for every kind,
the transport fills it in, and ADR 0021 needs the subject to come only from it.
Rules match each half on its own.

## Decisions
- These names were decided with the user on 2026-12-10, after `Intent`,
  `Synopsis`, `Invocation` and `Access` were turned down.
- `Record` is a value, not `*Record`. Nothing mutates it after creation or
  checks it for nil, so the pointer suggests sharing and absence that do not
  happen.

## Next
1. Turn the kind checks into methods of the per-kind interface:
   `info.Payload.(WritePayload)` in manager.go, and `RequestInfo.GPGSign()` and
   `RequestInfo.Search()` in request.go.
2. Rename `RequestInfo` to `Request`, `Request` to `Record`, `SenderInfo` to
   `Sender` and `Payload` to `RequestInfo`, and embed it. Update ADR 0015's
   wording.
3. Make `*Request` into a `Record` value.
