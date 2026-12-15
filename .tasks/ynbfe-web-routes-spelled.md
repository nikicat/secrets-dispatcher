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

The tests spell the API base too: about 30 bare `/api/v1/…` paths in
`web/tests/` and two in `web/src/lib/websocket.ts`, beside the `apiPath`
that `api.ts` now exports. Those go through the same generated routes.

Found by unsmell run 20261215-170247 (finding b2-6), widened by run
20261215-191540 (finding r1-3).

## Next
Follow `TestWebWireGolden` (`internal/api/webwire_test.go`): write the routes
into a generated TS module and have `api.ts` import them.
