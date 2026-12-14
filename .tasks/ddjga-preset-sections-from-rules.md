---
status: todo
tags: [presets, refactor, split-protocol]
---
# A preset's section headings are read as schema

## Goal
`presetSection` in `internal/httpproxy/presets_test.go` and `Section` in `scripts/check-presets.py` decide whether an operation is a read or a new-token operation by the YAML comment above it (`# Reads`, `# New tokens, keys and sign-in`). A comment is layout, so the meaning lives in two places that must agree: the heading and the rule that approves or denies the operation. Done when membership comes from the rules alone (an operation is a read when `<api>-reads` approves it), and the headings are layout only.

## Next
- The tests and the script take a read to be what the reads rule matches; the headings stay for people.
- Alternative: a typed field on the operation, which changes the config schema (ADR 0019).

Found by unsmell run 20261214-141725 (b2-10, cross-3).
