---
status: todo
tags: [web, refactor, compressed-doc]
---
# Rule.operation's comment is compressed

## Goal
In `web/src/lib/types.ts`, the comment on `Rule.operation` joins a second idea
with a semicolon. Done when it reads "The operations that the rule decides.
Absent means every operation." (The `destination` half was done on the
zod-boundary branch.)

Found by unsmell run 20261209-191115 (finding b4-9).
