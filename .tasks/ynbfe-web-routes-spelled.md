---
status: todo
tags: [web, refactor, split-protocol]
---
# The web UI spells each API route again

## Goal
`web/src/lib/api.ts` writes every route as a literal (`"/push"` twice,
`"/pending"`, `"/requests/…/approve"` and the rest) under `API_BASE`, while
Go spells them once in `internal/apiclient` (`PathPush` and its siblings).
Nothing checks that the two agree, so a renamed route breaks the web UI only
at run time. Done when the web UI's routes come from the Go side, checked the
way the wire golden checks messages.

Found by unsmell run 20261215-170247 (finding b2-6).

## Next
Follow `TestWebWireGolden` (`internal/api/webwire_test.go`): write the routes
into a generated TS module and have `api.ts` import them.
