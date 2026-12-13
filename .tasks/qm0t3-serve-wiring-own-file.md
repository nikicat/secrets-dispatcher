---
status: todo
tags: [refactor, cli, long-file]
---
# main.go holds both the CLI types and serve's process wiring

## Goal
`main.go:478-776`: main.go (800 lines) holds every subcommand's command-line
types and serve's process wiring (serveCmd, dispatcher, relay, API socket,
runners, logger); run.go and clientsecret.go already give other commands files
of their own. Found by unsmell run 20261213-233437 (b3-13).

## Next
Move serveCmd, dispatcher and their helpers to serve.go, a pure move. Best done
before nn3d5 and 5gzrr, which reshape the same code.
