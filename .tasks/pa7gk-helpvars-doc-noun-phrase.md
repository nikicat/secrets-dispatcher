---
status: todo
tags: [refactor, cli, wrong-doc]
---
# helpVars's doc opens with a noun phrase

## Goal
`main.go:117`: "The values that the help texts in commandLine interpolate." A
function doc starts with a verb by the repo's doc style. Found by unsmell run
20261213-233437 (b3-12).

## Next
"Returns the values that the help texts in commandLine interpolate."
