---
status: todo
tags: [refactor, main]
---
# serveCmd.Run is 150 lines of mixed altitude

## Goal
`serveCmd.Run` (`main.go`) mixes named steps with inline detail: the notifier
setup with co-dependent nil pointers (desktopNotifier and notifHandler), the
chain reader choice, the SSH-upstream check, API socket setup, a shutdown
defer and the runner loop.

Done when named builders hold the detail (notifications as one optional value
holding both the notifier and its handler, the chain reader, the ssh runner)
and Run reads as its steps.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b14-21).
