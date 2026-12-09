---
status: todo
tags: [approval, refactor]
---
# A payload's summary and description are strings that carry their bounds by convention

## Goal
`Payload.Summary()` and `Description()` (`internal/approval/payload.go`) return
`string`, but each has a bound from ADR 0016: one line of at most 80
characters, and at most 5 lines of at most 100 characters. Each Summary
implementation has to remember to call `summaryLine`, and one branch of
`HTTPRequestPayload.Summary` once forgot. Done when types such as
`approval.Summary` and `approval.Description`, built only by `summaryLine` and
`description.String`, are what the interface returns, and `internal/api`,
`internal/notification` and `internal/cli` convert them where they leave the
package.

## Next
Add the two types and their constructors, change the interface, and follow the
compiler.

Found by unsmell run 20261209-191115 (finding b1-4).
