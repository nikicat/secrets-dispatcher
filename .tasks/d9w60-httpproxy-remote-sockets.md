---
status: todo
deps: [Tmvk9e]
tags: [proxy, adr-0014]
---
# Serve the HTTP proxy on each remote's socket

part of Tjk1e0

## Goal
`serve` starts the proxy on one socket per configured remote, like signing (ADR 0011), from the credentials in the config, and the request's client is the remote. gh and git through it get a placeholder `GH_TOKEN` and slackcli a placeholder Slack token.

## Next
- Load each service's CA from the backend Secret Service; make one with `httpproxy.NewCA(service, hosts)` and store it when there is none or when `httpproxy.New` refuses it because the service's hosts changed. Remotes then re-trust that service's certificate, and say which services' CAs they trust.
- Implement `httpproxy.Secrets` with a lookup of the credential's item in the backend.
- Credentials and the proxy socket in the config; serve `httpproxy.New` on each remote's socket.
