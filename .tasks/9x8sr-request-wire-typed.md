---
status: todo
tags: [proxy, refactor]
---
# An operation's request is read by key

## Goal
`internal/httpproxy/operation.go:79-83`, `internal/httpproxy/operation.go:89`, `internal/httpproxy/operation.go:94-103`, `internal/httpproxy/operation.go:117-134`: operationWire.Request is a map[string]R. UnmarshalYAML reads host and path from it by key, deletes them, and counts what remains. MarshalYAML rebuilds the map by key. The schema of the request, an optional host, an optional path and one protocol key, lives in that key access and not in a type. UnmarshalYAML also mixes these details with its steps. The lines are unchanged.

Found by unsmell run 20261211-025306 (b2-7).

## Next
Add type requestWire[R any] struct { Host HostPattern `yaml:"host,omitempty"`; Path PathTemplate `yaml:"path,omitempty"`; Protocol map[string]R `yaml:",inline"` }, and make operationWire.Request a requestWire[R]. hostKey, pathKey, the deletes and the map building go. The one-key check reads len(w.Request.Protocol). Do this together with task 73v86, which retypes the protocol value.
