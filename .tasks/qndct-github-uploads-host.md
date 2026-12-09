---
status: todo
tags: [proxy, presets]
---
# gh release asset uploads get credentials through the proxy

## Goal
`gh release create/upload` posts assets to
`uploads.github.com/repos/{owner}/{repo}/releases/{release_id}/assets`. The
GitHub preset does not declare that host, so the request passes through with
the placeholder token and gets 401. Done means the preset declares
`uploads.github.com` with token auth and a `repos.uploadReleaseAsset`
operation that shows the asset name, and an upload works from a container.

## Next
Adding a host makes a new CA for the API: install it again on each server
(docs/REMOTE-PROXY.md, step 3).

## Related
- T7wkd9: the same new-host and CA step, for Slack files.
