---
status: todo
tags: [bug, sshagent]
---
# An ssh sign waiting for approval ignores shutdown

## Goal
`signWithApproval` (`internal/sshagent/proxy.go`) passes `context.TODO()` to
`Manager.RequireApproval`, though the agent is built per connection in
`Server.handleConnection`, which holds the connection's context. A sign that
waits for approval is not cancelled when the daemon shuts down.

Done when newProxyAgent takes the connection's context and signWithApproval
passes it.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b8-12).
