---
status: todo
tags: [proxy, refactor, duplication]
---
# proxy_test.go builds the service object 24 times

## Goal
`conn.Object(string(dbus.ServiceName), dbus.ServicePath)` is written 24 times in `proxy_test.go`.

Done when one helper (or a method on the test proxy) returns it.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b4-10).
