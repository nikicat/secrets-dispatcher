---
status: todo
tags: [config, refactor, repeated-derivation]
---
# NotificationDelay is converted at each use

## Goal
`main.go:582`, `main.go:640`: time.Duration(settings.Serve.NotificationDelay) is converted at main.go:582 and again at main.go:640; ServeSettings keeps config.Duration, so every consumer converts (also config.go:321-340).

Found by unsmell run 20261210-210331 (b8-8).

## Next
- ServeSettings carries time.Duration-typed accessors, or the HandlerConfig and ServerConfig take one notificationDelay value read once in Run
