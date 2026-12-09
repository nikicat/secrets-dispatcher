---
status: todo
tags: [proxy, presets]
---
# Four GitHub operations still match a slash-holding parameter as one segment

## Goal
In `docs/presets/github.yaml`, the last parameter of `repos.compareCommits` (`{basehead}`), `repos.getBranch` (`{branch}`), `repos.getReleaseByTag` (`{tag}`) and `issues.removeLabel` (`{name}`) can hold a slash, such as a branch `feature/x`. Each matches only one segment, so a raw `gh api` call with an unescaped slash is refused. Done when each one that GitHub serves unescaped uses `{name*}` (ADR 0019), with a row in `TestGitHubPreset`.

## Next
Check per endpoint that GitHub accepts the slash unescaped. Each one's more specific siblings already come before it, so first-match-wins is safe. Found by unsmell run 20261209-150726 (b2-5).

## Related
- Td412c: repos.getCommit, which also needs reordering.
