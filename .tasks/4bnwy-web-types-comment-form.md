---
status: todo
tags: [web, refactor, compressed-doc]
---
# Two comments in the web types are compressed

## Goal
In `web/src/lib/types.ts`, the comment on `destination` is a sentence trailing
its field, and the comment on `Rule.operation` joins a second idea with a
semicolon. Done when the first sits on its own line above the field and the
second reads "The operations that the rule decides. Absent means every
operation."

Found by unsmell run 20261209-191115 (finding b4-9).
