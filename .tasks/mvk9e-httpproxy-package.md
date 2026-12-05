---
status: todo
deps: [Tg1j87]
tags: [proxy, adr-0014]
---
# internal/httpproxy: intercept pinned hosts, swap the placeholder after approval

part of Tjk1e0

## Goal
A proxy built on elazarl/goproxy that tunnels every unpinned host with plain `CONNECT` and intercepts each host a credential is pinned to, with certificates from its own CA. A credential is declared: the Secret Service item, its hosts, the placeholder, and where it goes (header template, query parameter, path segment). Each intercepted request is an `http_request` approval. The proxy swaps the placeholder only on a pinned host, drops it from a redirect to another host, and denies endpoints marked as minting credentials. Tested against httptest servers.

## Decisions
- The CA key lives in the backend Secret Service.
