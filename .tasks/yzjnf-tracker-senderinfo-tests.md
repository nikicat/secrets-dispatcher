---
status: todo
tags: [tests, proxy]
---
# Tracker tests repeat their setup; two senderinfo tests test nothing

## Goal
- Each tracker test (`internal/proxy/tracker_test.go`) repeats the same setup
  (start daemon, connect tracker conn, newClientTracker, connect client, unique
  name) with narrating comments.
- `TestSenderInfoResolver_Resolve_PartialInfo` asserts a literal's own fields
  back; `TestNewSenderInfoResolver` only checks non-nil.

Done when one helper returns the tracker, client connection and client name
with t.Cleanup, and the two empty tests are deleted.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b12-23, b12-25).
