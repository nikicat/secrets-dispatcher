---
status: todo
tags: [approval, proxy, refactor, algebraic-blindness]
---
# An HTTP payload holds an operation run or a draft, not both

## Goal
`HTTPRequestPayload` (`internal/approval/http.go`) has `Op`, `Parameters`,
`Shown` and `Text`, which mean something only when `Draft` is nil, and `Draft`,
which means the request runs no operation. Nothing stops both being set, and
`Summary` tests `Text` before `runsNoOperation` as if they could. Done when the
payload holds one of two variants, an operation run (operation, parameters,
shown fields, text) or a draft (draft, method, URL), and `Summary` and
`Description` dispatch to each variant's own method. The wire keeps its JSON
shape, or ADR 0016's `data` changes with the web types.

## Next
Sketch the two variants and how the JSON decoder picks one.

Found by unsmell run 20261209-191115 (finding b1-14).
