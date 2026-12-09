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

`git.getRef` (`GET /repos/{owner}/{repo}/git/ref/{ref}`) and `git.deleteRef`
(`DELETE .../git/refs/{ref}`) in docs/presets/github.yaml hit the same limit:
`gh api repos/o/r/git/ref/heads/main` is refused unless the client escapes
the slash. Done also means both use the rest-of-path parameter.

gh's own commands escape it: they build paths with `safeurl.JoinPath`, which
runs `url.PathEscape` on each component, so `heads/main` goes out as
`heads%2Fmain` (api/queries_pr.go BranchDeleteRemote, pkg/cmd/release/shared
FetchRefSHA; checked in ~/src/gh-cli at 2006248). Only raw `gh api` calls are
refused.

## Next
Pick the spelling, keeping an escaped slash inside its segment (ADR 0019).
