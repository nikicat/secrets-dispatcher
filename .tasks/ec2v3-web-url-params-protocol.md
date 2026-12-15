---
status: todo
tags: [web, refactor, split-protocol]
---
# The login URL's query names are spelled in Go and again in the web UI

## Goal
The query parameters `token` and `request` are written in `internal/apiclient/client.go` (`BaseURL.LoginURL`, `BaseURL.RequestURL`) and read by hand in `web/src/App.svelte` (:220, :223, :229). Nothing checks that the two sides agree. `web/src/App.svelte:231` also rebuilds the URL as a string (`/?${remaining}`). Done when a test takes the login and focus URLs from the Go side and loads them in the page, and the URL is rebuilt with `new URL(location)` and `url.searchParams.delete("token")`.

## Next
Follow how `wire-golden.ts` takes messages from Go. Found by unsmell run 20261209-140551 (s-9).
