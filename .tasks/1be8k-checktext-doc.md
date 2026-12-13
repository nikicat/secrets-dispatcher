---
status: todo
tags: [proxy, refactor, wrong-doc]
---
# Operation.checkText's doc leaves out what Template.Check errors on

## Goal
`internal/httpproxy/text.go:36`: Operation.checkText's doc says it errors when a template reads an undeclared name, but Template.Check also errors when a template calls a function or template wrongly; the doc leaves out a (b) fact. The doc line is unchanged by the changeset.

Found by unsmell run 20261211-025306 (b1-16).

## Next
"Errors when a template fails Template.Check against the operation's declared names." so the contract points at its owner.
