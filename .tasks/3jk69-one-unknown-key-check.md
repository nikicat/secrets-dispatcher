---
status: todo
tags: [proxy, refactor]
---
# Two ways to refuse an unknown YAML key

## Goal
`internal/httpproxy/operation.go:144-177`: knownKeys, yamlKey and mappingKeys rebuild yaml.v3's KnownFields check by reflection because node.Decode drops it. The repo's other decoders, HTTPAPIEntry and the changeset's own OperationTemplates.UnmarshalYAML, use the yaml.v2 unmarshal form, which keeps the caller's KnownFields. So one repo has two ways to refuse an unknown key. They also differ in meaning. knownKeys refuses an unknown key even under a plain yaml.Unmarshal, and TestOperationRejects relies on that. The lines are unchanged.

Found by unsmell run 20261211-025306 (b2-6).

## Next
Option A: Operation.UnmarshalYAML and decodeLookupRequest take the `func(any) error` form, knownKeys and yamlKey go, and TestOperationRejects decodes with KnownFields(true), as the config loader does. Option B: keep knownKeys and move it, with mappingKeys, into a small yaml helper that both decoder styles share.
