---
status: todo
tags: [refactor, tests, sshagent]
---
# sshagent tests duplicate their setup; key lookup hashes blobs

## Goal
- `TestProxyAgent_SignApproved` and `TestProxyAgent_SignDenied`
  (`internal/sshagent/proxy_test.go`) repeat the same setup, signResult type,
  Sign goroutine and hand-rolled poll for a pending request.
- `findKeyComment` (`internal/sshagent/proxy.go`) hashes both keys with sha256
  to compare them, though `bytes.Equal` on the blobs does it; its doc narrates
  the mechanism.
- `proxyAgent.destination` is a `*string` whose doc explains its nil state;
  `approval.SSHSignItem` takes the same pointer.

Done when a setup helper and a `waitPending` built on `require.Eventually`
serve both tests, the lookup compares blobs, and the destination is a value
whose zero means unknown.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b8-11, b8-13, b8-14).
