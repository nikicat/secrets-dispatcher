---
status: todo
tags: [refactor, approval, api]
---
# SignedObject.Parse runs a line scanner over bytes in memory

## Goal
`SignedObject.Parse` (`internal/approval/signedobject.go`) runs a bufio.Scanner
with a 1 MiB line bound (maxSignedLine) over bytes already in memory, only to
split the header block from the body at the first empty line. The bound is
the only reason Parse can fail with something other than ErrNotSignable.

Done when Parse splits with `bytes.Cut(o, []byte("\n\n"))` and the headers
with strings.Split; maxSignedLine, its error and the oversized-line test cases
(`signedobject_test.go`, `gpgsign_json_test.go`, and
TestHandleGPGSignRequest_OversizedLineRejected in `internal/api/gpgsign_test.go`)
go. This accepts a long line.

## Next
Ask the user first whether the API should bound the request body instead,
since nothing else limits it.

Part of Tpqk2f. Found by the 2026-11-21 23:24 unsmell run (b4-15).
