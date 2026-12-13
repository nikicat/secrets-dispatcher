---
status: todo
tags: [config, httpproxy, refactor, duplication]
---
# The config is written as YAML in two ways

## Goal
`config.File.Save` writes the config with `yaml.Marshal`, which indents by 4. The HTTP proxy's draft for a refused request (`configYAML` in `internal/httpproxy/proxy.go`, ADR 0019) indents by 2, as `config.yaml.example` does. A user who pastes a draft into a saved config has to re-indent it. Done when one encoder in `internal/config` writes both, with one indent, and the `secrets-rule` skill's Step 5 states that indent.

## Decisions
- Changing `File.Save` rewrites the indentation of a user's saved config once. Decide whether that is acceptable or whether the draft follows `File.Save` instead.

## Related
- Tp06fv: forward, which builds the draft.
