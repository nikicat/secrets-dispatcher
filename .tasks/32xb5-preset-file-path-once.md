---
status: todo
tags: [presets, refactor, repeated-derivation]
---
# A preset's file is spelled `name + ".yaml"` in four places

## Goal
`readPreset` in `internal/httpproxy/presets_test.go` reads `../../docs/presets/<name>.yaml` from disk, while the binary reads the embedded `presets.Files`, and the `<name>.yaml` derivation is written in four places. Done when one function in `docs/presets` maps a preset name to its embedded file and every reader goes through it.

Found by unsmell run 20261214-141725 (b2-11).
