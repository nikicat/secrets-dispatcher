---
status: todo
tags: [refactor, presets]
---
# A preset names each read twice

## Goal
`docs/presets/slack.yaml` and `grafana.yaml` list every read twice: once under
the `# Reads` comment of `operations`, and again in the `<preset>-reads` rule.
`presetReads` in `internal/httpproxy/presets_test.go` keeps the two in step by
parsing that YAML comment, so a comment is part of the test's schema.

## Next
Pick one:
- Keep the list in the rule only, and have the test check that no write is in it.
- Mark a read on the operation itself, in a key the rule can select. This
  changes the config schema.
