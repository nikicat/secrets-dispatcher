---
status: todo
tags: [presets, refactor, inline-generic-machinery]
---
# check-presets edits the preset YAML by hand

## Goal
`scripts/presets/editing.py` is a hand-written round-trip YAML editor: fixed indents, block ends, entry texts and one-line flow mapping surgery, to keep comments and layout when `--write` adds operations and sets show lists. ruamel.yaml's round-trip mode does this as a library. Decide whether to adopt it.

## Next
- Try ruamel.yaml round-trip on docs/presets/github.yaml: load and dump unchanged must be byte-identical (flow-style one-line entries, widths, quoting). If so, port `--write` onto it and delete editing.py (unsmell run 20261214-210143, b5-15).
- If it reflows the file, keep editing.py.
