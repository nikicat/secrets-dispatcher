---
status: todo
deps: [Tmvk9e]
tags: [proxy, adr-0014]
---
# Serve the HTTP proxy on each remote's socket

part of Tjk1e0

## Goal
`serve` starts the proxy on one socket per configured remote, like signing (ADR 0011), from the credentials in the config, and the request's client is the remote. gh and git through it get a placeholder `GH_TOKEN` and slackcli a placeholder Slack token.
