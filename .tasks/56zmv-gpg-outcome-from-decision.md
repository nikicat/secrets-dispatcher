---
status: todo
tags: [gpg, refactor, if-forest]
---
# The gpg thin client reports how and by whom a request ended

## Goal
A bug. `OutcomeOf` in `internal/gpgsign/outcome.go` keeps only
`entry.Decision.Resolution()` and drops the decider. So when a deny rule ends a
gpg_sign request, `unsigned.report` prints "signing request denied by user".
When an ignore rule ends one, `ResolutionIgnored` falls through to "unexpected
result" and exit status `exitSystemError`. The user is told the wrong thing,
and git sees a system error for a rule doing its job. `report` also switches on
the resolution value.

`OutcomeOf`'s doc says "a settled request" for any ended request, while
"settled" now means a request settled at once (decision.go). The same loose use
is at `internal/approval/request.go:58`.

This may land with Tamhex, which moves gpg signing onto the decision flow.

## Next
Carry the decision, resolution and decider, on the sign outcome's wire. Build
the message from the decider's label and the resolution, with no switch over
resolution values. Fix the doc to "Returns the outcome of an ended request, as
History records it.", and the same word in request.go.

## Related
- Tamhex: gpg signing sits on top of the decision flow.
