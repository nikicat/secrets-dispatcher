---
status: todo
tags: [refactor, service, wrong-doc]
---
# The systemd package doc names its users, not what it holds

## Goal
`internal/systemd/unit.go:1-2` says the package "holds what the packages that
install systemd units or ask systemd about one share". That names its users.
It holds unit names, unit files, drop-ins and ExecStart lines.

## Next
Rewrite the package doc by the decision behind the package, or delete it.

Found by unsmell run 20261211-174356 (r2-3).
