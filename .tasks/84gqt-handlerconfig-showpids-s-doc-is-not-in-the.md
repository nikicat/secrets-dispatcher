---
status: todo
tags: [notification, refactor, wrong-doc]
---
# HandlerConfig.ShowPIDs's doc is not in the boolean form

## Goal
`internal/notification/handler.go:161`: HandlerConfig.ShowPIDs is a bool whose doc ("Each process of a chain shows its PID.") is not in the "True if … False otherwise." form of Doc style.

Found by unsmell run 20261210-210331 (b7-4).

## Next
- // True if each process of a request's chain shows its PID.
