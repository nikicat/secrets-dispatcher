---
status: todo
tags: [web]
---
# History items in the web UI expand to show the whole request

## Goal
Clicking a history item in the web UI opens all of the request's details: the requester and its process chain, the payload (the method and full URL for an HTTP request, the items and attributes for a secret read), the matched rule, and the resolution and its time. Pending requests already show these in RequestCard. Done means a history item is collapsed by default and opens to that view, and finding out why a request was refused no longer needs the API's /api/v1/log.

## State
web/src/lib/HistoryEntry.svelte shows a one-line summary. The only part that opens is the `<details class="draft">` of a refused HTTP request (line 99), which holds the operation and rule drafts.

## Next
See which of RequestCard's detail parts (ProcessChain, PropsTable, payload.ts) a history item can reuse, and wrap the item in one `<details>`, with the draft inside it.
