---
status: todo
tags: [notification, refactor, duplication]
---
# A notification test spells the test handler's config to set one option

## Goal
`TestHandler_FormatBody_ProcessChainExact`
(`internal/notification/handler_test.go`) builds its handler with a
`HandlerConfig` literal that repeats `newTestHandlerWithDelay`'s, only to set
`ShowPIDs`. Done when the helper takes that option (or a config tweak) and the
test calls it.

Found by unsmell run 20261209-191115 (finding b3-11).
