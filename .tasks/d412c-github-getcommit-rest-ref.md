---
status: todo
tags: [proxy, presets]
---
# repos.getCommit matches a ref with slashes only when it is escaped

## Goal
`repos.getCommit` (`/repos/{owner}/{repo}/commits/{ref}` in `docs/presets/github.yaml`) cannot take `{ref*}` where it stands. It comes before four `/commits/{ref}/...` operations, and the first match wins (ADR 0019), so it would take their requests. Done when it is declared after them with `{ref*}`, and `TestGitHubPreset` has rows for a nested ref and for one sibling.

## Next
Move it below the `commits/{ref}/...` operations, then switch it. Found by unsmell run 20261209-150726 (b2-6).

## Related
- Teze2b: the other GitHub operations that need `{name*}`.
