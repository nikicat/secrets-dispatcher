---
status: todo
tags: [api, refactor, restated-code]
---
# A comment restates SetSessionCookie

## Goal
`internal/api/handlers.go:231`: '// Set the session cookie' restates h.auth.SetSessionCookie on the next line. The line is unchanged.

Found by unsmell run 20261210-210331 (b3-13).

## Next
- delete the comment
