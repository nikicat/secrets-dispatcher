---
status: todo
tags: [logging]
---
# Every request is logged when it is created and when it ends

## Goal
The journal says what each request asked for, who asked, and how it ended.
Today only gpg.sign logs that (`api/gpgsign.go`, `api/remote.go`). An HTTP
request's audit line has its method, URL and status, but no request id,
operation, params or shown fields. A Secret Service call's `dbus_call` line has
no request id. The Manager logs `rule matched` without the request id, and the
notification handler logs only the request id. So an HTTP or secret request's
id cannot be tied to what it was or how it ended.

Done means the Manager logs one shape for every kind:
- `request created`: id, operation, params, summary, requester (process chain
  or remote), shown fields;
- `request resolved`: id, resolution, what decided it (rule name,
  notification, CLI, web UI, expiry), and how long it waited.

The gpg-only created and resolved lines go. The `dbus_call` and `http_request`
audit lines stay as the transport log and gain `request_id`. The full
description (a commit's file list, a PR body) stays out of the log.

## Related
- Tbej8r: the summary these lines carry.
