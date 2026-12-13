---
status: todo
tags: [approval, refactor, duplication]
---
# gpgsign_test.go tests the Manager's generic behaviour

## Goal
`internal/approval/gpgsign_test.go:30-124`: TestCreate_GPGSign_ValidInfo, _Expiry, _Resolve, _InfoPreserved and _Concurrent test generic Manager behaviour (create, expiry, decide, concurrency) with a gpg_sign payload, overlapping manager_test.go (TestManager_Concurrent:97, TestManager_Observer_Expired:282, TestManager_Decide_*)

Found by unsmell run 20261210-210331 (b2-10).

## Next
- fold what manager_test.go lacks into it with getSecretRequest and delete the rest, with findEvent and sampleGPGSignRequest if unused
