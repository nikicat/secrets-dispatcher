---
status: todo
tags: [docs]
---
# The launch kit still tells people to pair the tool with a sandbox

## Goal
`docs/launch/LAUNCH-KIT.md:179` ends a draft reply with "separate problem,
pair with a sandbox". ADR 0026 says a same-kernel sandbox is not a boundary,
and README no longer gives that advice. The kit's "not a sandbox" lines
(124, 173, 242) are still true.

## Next
Say instead that an untrusted agent runs in a VM that asks the dispatcher
from another host (ADR 0026).

Found by unsmell run 20261211-174356 (r1-8).
