---
status: todo
tags: [docs, tests]
---
# The exe-only rule match is stated in three places

## Goal
"Auto-approve rules match only on the invoker's exe (ADR 0005)" is stated on
`Request.AutoApprovable` (`internal/approval/manager.go`), in `testSender`'s
doc and in the CommSpoof test's doc (`internal/approval/autoapprove_test.go`),
and again in api's tests.

Done when `AutoApprovable` owns the fact: the test docs say only what they
check (the CommSpoof doc keeps its scenario) and `testSender`'s second sentence
goes.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b6-14, x-15).
