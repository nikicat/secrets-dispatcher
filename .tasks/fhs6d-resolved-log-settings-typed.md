---
status: todo
tags: [refactor, config, primitive-obsession]
---
# Resolved log settings share the raw config's types

## Goal
`ServeSettings.LogLevel` and `LogFormat` are never empty once resolved
(`internal/config/config.go:66-67`), yet they have the same types as the raw
`ServeConfig` values. So `LogLevel.Level()` still fills in its own default
(`internal/config/logging.go:34-43`), and `logging_test.go` tests it with "".
Since the `daemon` command went, no caller can pass an empty value.

## Next
Give resolved settings a type that cannot be empty, or make `Level()` map
without defaulting and drop the "" case, so defaulting happens once, in
`withDefaults`.

Found by unsmell run 20261211-174356 (b1-6).
