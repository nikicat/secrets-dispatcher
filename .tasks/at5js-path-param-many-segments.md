---
status: todo
tags: [proxy, presets]
---
# An operation's path can end in a parameter that takes several segments

## Goal
`repos.getContent` (`GET /repos/{owner}/{repo}/contents/{path}`) matches only
a top-level file, because a path parameter is one segment
(internal/httpproxy/operation.go). `gh api repos/o/r/contents/a/b.txt` is
refused. Done means a template can say that its last parameter takes the rest
of the path (for example `{path*}`), the GitHub preset uses it for
`contents`, and a test covers a nested path.

## Next
Pick the spelling, keeping an escaped slash inside its segment (ADR 0019).
