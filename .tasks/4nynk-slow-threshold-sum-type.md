---
status: todo
tags: [refactor, config, algebraic-blindness]
---
# The slow-call threshold encodes "off" as nil and 0

## Goal
`internal/config/config.go:281-283`, `:351` (also `:76`, `:388-393`):
`ServeConfig.UpstreamSlowThreshold` is a `*Duration` with three states (nil is
the default, 0 turns the report off, else the threshold), so its doc must
explain them; `ServeSettings` carries 0 as "off". Found by unsmell run
20261213-233437 (b2-9).

## Next
A `SlowThreshold` type that parses "off" or a duration into a sum (off |
threshold), used by both structs and by `SlowCallNotifier`; keep "0s" parsing
as off for old configs. Changes the YAML format, so ask before doing it.
