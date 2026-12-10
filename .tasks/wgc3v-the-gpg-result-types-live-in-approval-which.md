---
status: todo
tags: [approval, gpg, refactor]
---
# The gpg result types live in approval, which no longer uses them

## Goal
`internal/approval/gpgsign.go:256-352`: GPGResult, GPGRan, GPGNotRun, GPGNotRunReason, GPGResultJSON and gpgNotRunExitStatus are used by no approval code once the changeset removed HistoryEntry.gpgResult (request.go:141) and RecordSettledGPGSign; their only users are internal/api and internal/gpgsign, and the Manager is to know no request type

Found by unsmell run 20261210-210331 (b2-3).

## Next
- move the gpg result types and TestGPGResultJSON into internal/gpgsign beside SignOutcome (gpgsign already imports approval, api imports gpgsign, so no cycle)
