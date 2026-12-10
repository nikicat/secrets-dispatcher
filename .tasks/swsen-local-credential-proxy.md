---
status: todo
tags: [httpproxy, security]
---
# Local tools such as gh go through the credential proxy

## Goal
`gh` on the daemon's host reads the real token from the keyring item
`gh:github.com`, so its requests are invisible to the dispatcher. ADR 0022
(proposed) has the proxy also listen on loopback for the daemon's own user,
and decide each request by the caller's process chain. Done when the host's
`gh` holds only a client secret, its writes wait for approval, and the
`gh:github.com` item is denied to local clients.

## Decisions
- Rejected: making the host one more remote, reached through a loopback port
  forwarded to its socket. It needs no code, but its rules see only "this
  host", not which process asks.

## Next
- Accept or revise ADR 0022.
- A loopback listener in `internal/httpproxy`, under a configured address.
- On accept, find the peer's uid and pid with `sock_diag` (netlink
  `inet_diag`), map the socket inode to a process through `/proc/*/fd`, and
  resolve the chain as the Secret Service side does. Close the connection for
  another uid or an unknown process.
- A client secret per API for local clients. Rules match the process chain as
  the client.
- A `gh` shim and the CA bundle for the host. The zxc-fleet dev Feature's
  `proxy.sh` and `gh` shim already do this for containers.
