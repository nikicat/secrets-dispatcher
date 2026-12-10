# ADR 0022: the credential proxy serves local processes, identified by their process chain

Date: 2026-12-10 · Status: proposed

Amends [ADR 0014](0014-http-credential-proxy.md).

## Context

The credential proxy serves only remotes, one socket each (ADR 0014). A tool on
the daemon's own host, such as `gh`, still reads the real token from the
keyring. The read is approved, but after it the token sits in the tool's
process, and the dispatcher never sees what the tool does with it. That is the
problem ADR 0014 solved for remotes.

A local tool cannot use a remote's socket: `HTTPS_PROXY` takes a TCP address,
not a unix socket. Treating the host as one more remote, through a loopback
port forwarded to its socket, would work with no code. But a rule would then
know only "this host", and could not tell `gh` from any other local process.
The Secret Service side already tells them apart by the process chain
(ADR 0005).

## Decision

**The proxy also listens on a loopback TCP port for processes of the daemon's
own user, and a request from it is decided by the caller's process chain, as a
Secret Service call is.**

- **The caller is found from the connection.** On accept, the daemon looks up
  the peer socket with the kernel's socket diagnostics (`sock_diag`), and finds
  its owner's uid and the process that holds it. A connection from another uid,
  or one whose process cannot be found, is closed before any request is read.
- **Rules match the process chain.** A request's client is that chain, with the
  same matchers as a Secret Service call (`exe`, `unit`; `name` and `args` stay
  advisory). The rules of a remote do not apply.
- **A local client still sends a client secret.** Each API has one for local
  clients, made and kept like a remote's (ADR 0014). A process must read it
  from the Secret Service, which rules gate, before the proxy accepts it. The
  process chain alone is not enough, because a pid can be reused between the
  lookup and the request.
- **Only the tools that need a token use the proxy.** A shim gives such a tool
  the proxy's address, the API's CA added to the system bundle, and the client
  secret. Everything else on the host goes out directly.

## Consequences

- The real token never reaches a local tool. The item it is read from, such as
  `gh:github.com`, can be denied to every local client, since the proxy reads
  the backend directly.
- Every write from a local tool waits for approval, as a remote's does.
  Read-only operations can be approved by rule.
- The CA of each API the shim trusts can mint certificates for that API's hosts
  only (ADR 0014), so trusting it on the host widens nothing else.
- Finding the process behind a TCP connection costs a `sock_diag` query and a
  scan of `/proc` per connection, not per request.
- The port is open to every local user. The uid check and the client secret
  keep them out, as the client secret does on a remote (ADR 0014).
