---
status: doing
tags: [httpproxy, security]
---
# Local tools such as gh go through the credential proxy

## Goal
`gh` on the daemon's host reads the real token from the keyring item
`gh:github.com`, so its requests are invisible to the dispatcher. ADR 0022
gives each local profile a network namespace that the daemon creates, with
the proxy listening on its loopback. Done when the host's `gh`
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

## State
Profiles, their namespaces, `secrets-dispatcher run` and docs are in place,
checked end to end with a mock keyring: an allowed operation passes, an
unknown one gets 403, a direct connection fails, and `--secret-env` reads the
profile's client secret.

## Next
- Process-chain matching: find the peer in the namespace's socket table via
  `/proc/<pid>/net/tcp` of a process inside it, then its holder by inode, and
  file it in the request's sender.
- The presets' read rules name `client: "remote:*"`, so a profile's reads
  prompt. Decide whether they also cover `profile:*`.
- On the host: a `gh` shim that calls `run --profile … --secret-env
  GH_TOKEN=github`, and a rule that denies `gh:github.com` to local clients.
