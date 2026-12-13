---
status: todo
tags: [httpproxy, refactor, mixed-altitude]
---
# Proxy.Handler configures goproxy between its steps

## Goal
`Proxy.Handler` in `internal/httpproxy/proxy.go` loads the client's
secrets and builds the client's handler, and between those steps it sets up
goproxy inline, with the CONNECT rule (MITM only for an API's host) as a
closure. Done when Handler reads as its steps.

Found by unsmell run 20261213-211334 (b6-9).

## Next
The CONNECT rule becomes a method, such as
`(p *Proxy) connect(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string)`,
and the goproxy set-up a method of the client's handler (`clientHandler`) that returns the
`*goproxy.ProxyHttpServer`.
