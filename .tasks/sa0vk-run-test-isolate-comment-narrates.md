---
status: todo
tags: [gpg, refactor, narrating-doc]
---
# run_test's isolate comment narrates its setup

## Goal
`internal/gpgsign/run_test.go:86-90` comments the isolate closure in five
lines, over the three-line limit. It narrates the setup (PATH order, the real
PATH kept for cat and sh, config, cookie and socket pointed at missing paths)
before its one reason. The fake script's comment at :75-76 narrates too
(unsmell run 20261210-222626, finding b2-12).

## Next
- keep only the reason, e.g. "The fake gpg comes first in PATH. Config, state
  and socket paths do not exist, so a Run that signs instead of delegating
  fails."
