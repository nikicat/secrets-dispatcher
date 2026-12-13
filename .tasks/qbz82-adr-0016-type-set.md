---
status: todo
tags: [docs, refactor, wrong-doc]
---
# ADR 0016's set of request types leaves out http_request

## Goal
ADR 0016's `type` row lists the finite set of types as seven and omits
`http_request` (`internal/approval/http.go`), which ADR 0014 and ADR 0019
added. Done when the row names it, as a dated amendment in the ADR's style.

Found by unsmell run 20261209-191115 (finding b4-12).
