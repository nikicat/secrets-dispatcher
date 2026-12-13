---
status: todo
tags: [refactor, proxy, speculative-generality]
---
# procutil.IsShell is exported but used only inside procutil

## Goal
`IsShell` (`internal/procutil/procutil.go:23`) has no caller outside
procutil.

## Next
Unexport it as `isShell`.

Found by unsmell run 20261211-174356 (b2-7).
