---
status: todo
tags: [refactor, cli, wrong-doc]
---
# The package doc says there are three ways in; there are four

## Goal
`main.go:1-3`: the doc lists the Secret Service, the ssh-agent and gpg signing,
but the HTTP credential proxy for remotes and profiles (ADR 0014, ADR 0022) is
a fourth way in, so the doc is false. Found by unsmell run 20261213-233437
(b3-5).

## Next
State the four ways in, or drop the enumeration. Do it with ds39x, which
de-duplicates the first sentence of the same doc.
