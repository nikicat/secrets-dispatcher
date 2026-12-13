---
status: todo
tags: [proxy, refactor, duplication]
---
# TestProxyPassesDHRefusalThrough checks its D-Bus error by hand

## Goal
`proxy_test.go` ~570-572 writes the errors.As and name check that `requireDBusError` owns.

Done when it calls `requireDBusError(t, call.Err, dbus.NotSupported)`.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b4-6).
