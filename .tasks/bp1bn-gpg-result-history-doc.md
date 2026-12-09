---
status: todo
tags: [go, refactor]
---
# History's gpgResult names its setters, not its meaning

## Goal
internal/approval/request.go: `HistoryEntry.gpgResult`'s doc lists who sets it (ApproveGPGSign, RecordAutoApprovedGPGSign) instead of what it means, and the field matters only for an approved gpg_sign request. HistoryEntry now has two optional fields (Rule, gpgResult), each set after the entry is built.

## Next
Doc states the contract ("Zero unless a gpg_sign request was approved."), or the gpg outcome moves into a per-kind part of the entry. Found by unsmell run 20261209-020107 (b1-4).
