# ADR 0014: an HTTP proxy that attaches credentials after approval

Date: 2026-11-18 · Status: proposed

## Context

A remote client that reads a token through the dispatcher is asked about the
read, not about what it does with the token. Once approved, the token is on the
remote host, and every later request it signs is invisible to the dispatcher
([ADR 0002](0002-visibility-not-isolation.md)). The approval cannot say "this
pushes three commits to main" or "this posts a message to #general", because the
dispatcher never sees those requests.

A credential injection proxy sees them. The client holds a placeholder, and the
proxy replaces it with the real credential on the way out, after its rules or
the user let the request through.

## Decision

**The daemon runs an HTTP proxy that attaches credentials from the backend
Secret Service to the requests it lets through.**

- **Per-remote sockets.** The proxy listens on one socket per configured remote,
  like signing ([ADR 0011](0011-remote-signing-through-per-remote-sockets.md)).
  The socket a request arrives on names the remote.
- **TLS is intercepted only for hosts that a credential is pinned to.** The
  proxy mints a certificate for such a host from the CA of the host's service,
  whose key lives in the backend Secret Service. Every other host gets a plain
  `CONNECT` tunnel.
- **Each service has its own CA, which can sign only for that service's
  hosts.** Its critical name constraints permit those hosts and exclude every
  other name, so a client that trusts it trusts it for nothing else, even if
  its key leaks. A client trusts only the CAs of the services it uses, and a
  new service changes no existing trust. A DNS constraint also permits the
  host's subdomains (RFC 5280), and a service's CA is made anew when its hosts
  change.
- **A credential is declared, not coded:** the Secret Service item that holds
  it, the hosts it is pinned to, and the placeholder. The proxy swaps the
  placeholder wherever the request carries it in a header, the path or the
  query, decoding a Basic `Authorization` header first, since git sends a
  token as its password. It swaps it only on an HTTPS request to a pinned host,
  and it never follows a redirect, so the credential reaches no other host.
- **Endpoints that mint credentials are denied by trust rules**, with an `http`
  matcher on their method, host and path, like any other request.
- **A credential is provisioned in the backend outside the proxy.** A remote
  never logs in: a login such as `gh auth login` gets its token from an
  endpoint that mints credentials, which the proxy denies, and the token would
  land on the remote. The token is stored on the daemon's host instead, by the
  service's own client run there without the proxy, such as `gh auth login`,
  which keeps it in the keyring, or by storing it in the backend by hand. A
  credential may name an item that such a client already keeps, so one token
  serves both. The remote gets only the placeholder, for example in `GH_TOKEN`.
- **Each request is a `http_request` approval request.** Trust rules match it on
  client, method, host and path, and approve, deny or leave it to the user, as
  for other request types.
- **The approval shows the request decoded.** The generic view is method, URL
  and the body as JSON or form fields. Decoders exist per protocol, not per
  service: GraphQL (operation and variables) and git smart HTTP (the refs a
  push updates).
- **The proxy can run without a desktop.** A daemon on a server then runs on
  rules alone, and a request no rule approves is denied.

## Consequences

- A remote client never holds the credential, so it can neither keep it nor
  use it outside the proxy.
- Each client must trust the CA of each service it uses and send its traffic
  through the proxy. It trusts a service's CA again whenever that service's
  hosts change. A client that ignores name constraints would trust the CA for
  any host. Clients that pin certificates cannot be proxied.
- A request with a large body, such as a git push, is buffered until it is
  approved.
- Schemes that sign each request (AWS SigV4) or trade a credential for another
  (a GCP service account for an access token) need code of their own, one per
  scheme.
- The proxy hides credentials but does not confine the client. A client can
  still send data to any host it can reach.
- An expired or revoked credential is provisioned again on the daemon's host,
  and the remotes need no change.

## Alternatives considered

- **Capturing a minted token.** The proxy could let a login's token endpoint
  through with approval, store the token from the response in the backend,
  and hand the remote the placeholder in its place. A login on the remote
  would then work. It needs code that rewrites responses, one per service, so
  provisioning on the daemon's host was chosen instead.
