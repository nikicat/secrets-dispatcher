---
status: todo
tags: [refactor, cli, mixed-altitude]
---
# configEditCmd.Run mixes its steps with exec and comparison detail

## Goal
`main.go:311-364`: Run mixes steps (create dir, run editor, validate, restart)
with detail (exec.Command stdio wiring), an inline decision
(`string(before) == string(after)`) and stderr messages, in 50 lines. Found by
unsmell run 20261213-233437 (b3-9).

## Next
Extract `runEditor(editor, path)` and a changed step (`bytes.Equal`), leaving
Run as its steps.
