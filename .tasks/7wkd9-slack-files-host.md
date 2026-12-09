---
status: todo
tags: [proxy, presets]
---
# slackcli's file downloads get credentials through the proxy

## Goal
`slackcli files download` and `files transcript` fetch `url_private` from
`files.slack.com` with the bearer token. The Slack preset declares only
`slack.com`, so these requests pass through without credentials and get 401
with the container's placeholder token. Done means the preset declares
`files.slack.com` with bearer auth and a read operation for
`/files-pri/{file}/{name}` (and `files-tmb` if transcripts need it), and a
download works from a container.

## Decisions
- Uploads (`files.getUploadURLExternal`'s `upload_url`) need no token; they
  stay pass-through.

## Next
Adding a host makes a new CA for the API: install it again on each server
(docs/REMOTE-PROXY.md, step 3).

## Related
- Tqndct: the same new-host and CA step, for GitHub uploads.
