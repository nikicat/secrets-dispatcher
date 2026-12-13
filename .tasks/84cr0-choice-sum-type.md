---
status: todo
tags: [approval, refactor, algebraic-blindness]
---
# Choice is a sum type with one variant per answer

## Goal
`Choice` in `internal/approval/choices.go` is `{id, rule}`, and `rule` means
something only when `id` is `ChoiceAddRule`. `Choice.Rule()` returns
`(rule, id == ChoiceAddRule)`, and `UnmarshalJSON` switches on the id. The type
lets an approve choice carry a rule, and each new choice adds a case to the
switch. `Rule()` has no caller outside `MarshalJSON` and choices_test.

## Next
Make `Choice` a sum type with per-variant methods: approve, deny,
add-rule with its `Rule`, and unknown with its id. Each variant marshals
itself. The decoder is a map from `ChoiceID` to a constructor, with the
unknown variant as the fallback. The wire shape stays. Update the callers in
`internal/cli/wire_test.go` and choices_test.
