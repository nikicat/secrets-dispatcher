---
status: todo
tags: [refactor, cli, api]
---
# cli mirrors the API's JSON types by hand

## Goal
`internal/cli/client.go` (ItemInfo, RequestRecord, PendingEntry, HistoryEntry,
PendingResponse, HistoryResponse) mirrors the api types by hand, so each JSON
key is spelled in two Go packages, and the mirror lags.

Done when each key has one spelling: cli decodes into the api types (cli_test
already imports api) and keeps its methods on a local wrapper, or the wire
types move to a package that api and cli both import. Related: Ttkncw
does the same for the web.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b1-16).
