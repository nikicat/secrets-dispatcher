---
status: todo
tags: [refactor, httpproxy]
---
# An operation's request pattern is parsed three times

## Goal
`Operation.pattern` in internal/httpproxy/operation.go keeps the protocol's
value as a raw `yaml.Node`. `UnmarshalYAML` builds a throwaway protocol set
only to validate it, and `protocolsOf` parses it again when the API loads and
when its lookups resolve. Since 0021e56 that check also wraps the operation in a `servedOperation`
with no full name and no defaults. Found by unsmell run 20261210-173200
(b3-13, r1-1).

## Next
The protocol parses the value once in `UnmarshalYAML` into a typed pattern
that `Operation` holds and marshals back, so `UnmarshalYAML` builds neither a
protocol set nor a `servedOperation`.
