---
status: todo
tags: [bug, httpproxy]
---
# A {name*} part with an escaped slash does not fill back as it matched

## Goal
`PathTemplate.fill` in internal/httpproxy/pathtemplate.go is documented to
invert `match`. It does not for a `{name*}` part that holds an escaped slash.
`/x/a%2Fb/c` matches `/x/{p*}` as `a/b/c`, because the bind joins the parts with
slashes (ADR 0019), and `fill` then gives `/x/a/b/c`.
`TestPathTemplateFillInvertsMatch` tests an escaped slash only in a `{name}`
segment. Found by unsmell run 20261210-173200 (r1-7). Related: Td412c.

## Next
Either `restSegment.match` refuses a part that holds a slash, which changes
which client requests match an operation, or `fill`'s doc names the exception
and a test pins it.
