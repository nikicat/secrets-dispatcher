---
status: todo
tags: [refactor, cli, duplicated-knowledge]
---
# The CLI's description is written twice in main.go

## Goal
The package doc (`main.go:1-3`) and `kong.Description` (`main.go:107`) spell
the same sentence: "Stands between applications and the user's secrets and
asks the user to approve each access."

## Next
Keep it in one place: a constant that `kong.Description` uses, and a package
doc that does not repeat it.

Found by unsmell run 20261211-174356 (b1-7).
