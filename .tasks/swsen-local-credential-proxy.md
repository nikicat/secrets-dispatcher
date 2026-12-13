---
status: todo
tags: [httpproxy, security]
---
# Local tools such as gh go through the credential proxy

## Goal
`gh` on the daemon's host reads the real token from the keyring item
`gh:github.com`, so its requests are invisible to the dispatcher. ADR 0022
(proposed) gives each local profile a network namespace that the daemon
creates, with the proxy listening on its loopback. Done when the host's `gh`
runs in a profile's namespace holding only a client secret, its writes wait
for approval, and the `gh:github.com` item is denied to local clients.

## Decisions
- Rejected: making the host one more remote, reached through a loopback port
  forwarded to its socket. Its rules see only "this host".
- Rejected: a loopback port on the host with the caller found by `sock_diag`.
  A tool could still reach the internet around the proxy.
- Rejected: a namespace per run made by a launcher that forwards TCP to a unix
  socket. It needs a forwarder per run.
- Each profile keeps a client secret per API, to tell two configs of one tool
  apart.

## Next
- Accept ADR 0022 as revised.
- Profiles in the config, each with its APIs and client secrets as a remote.
- A hidden helper subcommand: starts in a new user and network namespace,
  brings `lo` up, listens on loopback, and returns the listener and namespace
  files over an inherited socket pair with `SCM_RIGHTS`.
- The proxy accepts on each profile's listener, with the profile as client.
- Process-chain matching: find the peer in the namespace's socket table via
  `/proc/<pid>/net/tcp` of a process inside it, then its holder by inode.
- A launcher (`nsenter --preserve-credentials`) that sets `HTTPS_PROXY`, the
  CA bundle and the client secret, and a `gh` shim built on it. The
  zxc-fleet dev Feature's `proxy.sh` and `gh` shim do the same for containers.
