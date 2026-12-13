---
status: todo
tags: [refactor, presets, missing-receiver]
---
# The preset test helpers take the preset name, each on its own

## Goal
In `internal/httpproxy/presets_test.go`, `loadPreset`, `readPreset`,
`startPreset`, `servePreset` and `presetReads` all take the preset's name, and
`presetReads` parses the file again after `loadPreset` has. So
`TestReadsAreApproved` parses each preset three times.

## Next
A `preset` type built once from the name, holding the file, the API and the
rules, with `reads()` and `serve()` as its methods.
