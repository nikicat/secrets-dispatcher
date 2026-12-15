---
status: todo
tags: [refactor, config, repeated-derivation]
---
# serve's durations are converted at each call site

## Goal
`time.Duration(settings.Serve.NotificationDelay)` is written at two call sites
in `main.go`, and `SessionIdle` is converted the same way. Give
`config.Duration` a `D() time.Duration` method, or give `ServeSettings` typed
accessors, so each conversion is written once.

Found by unsmell run 20261215-092754 (finding b5-11), on lines that run did
not change.
