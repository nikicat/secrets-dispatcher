# ADR 0014: an HTTP proxy that attaches credentials after approval

Date: 2026-11-18 · Status: accepted, amended by
[ADR 0019](0019-proxied-requests-are-declared-operations.md),
[ADR 0022](0022-the-credential-proxy-serves-local-processes.md) and
[ADR 0023](0023-presets-ship-in-the-binary.md)

## Context

A remote client that reads a token through the dispatcher is asked about the
read, not about what it does with the token. Once approved, the token is on the
remote host, and every later request it signs is invisible to the dispatcher
([ADR 0002](0002-visibility-not-isolation.md)). The approval cannot say "this
pushes three commits to main" or "this posts a message to #general", because the
dispatcher never sees those requests.

A credential injection proxy sees them. The client authenticates to the proxy
with a secret of its own, and the proxy sends the request on with the real
credential, after its rules or the user let the request through.

## Decision

**The daemon runs an HTTP proxy that attaches credentials from the backend
Secret Service to the requests it lets through.**

- **Per-remote sockets.** The proxy listens on one socket per configured remote,
  like signing ([ADR 0011](0011-remote-signing-through-per-remote-sockets.md)).
  The socket a request arrives on names the remote.
- **TLS is intercepted only for the hosts of a configured API.** The proxy
  mints a certificate for such a host from the CA of the host's API, whose key
  lives in the backend Secret Service. Every other host gets a plain `CONNECT`
  tunnel.
- **Each API has its own CA, which can sign only for that API's hosts.** Its
  critical name constraints permit those hosts and exclude every other name,
  so a client that trusts it trusts it for nothing else, even if its key
  leaks. A client trusts only the CAs of the APIs it uses, and a new API
  changes no existing trust. A DNS constraint also permits the host's
  subdomains (RFC 5280). An API's CA is made anew when its hosts change, and
  each client must then trust the new one. A remote fetches the certificates
  from its own proxy socket, at `/ca/<api>.pem`. (Amended 2026-12-13 by
  ADR 0022: all of them at once, at `/ca.pem`.)
- **An API is declared, not coded:** its name, its hosts, and its routes. A
  route matches a host and a path, and names how its requests authenticate:
  an `Authorization` scheme (Bearer, `token` or Basic), or none. A route's
  path is a glob in which `**` also matches across slashes, so one route, such
  as `/alice/repo.git/**`, covers a repository's whole git smart-HTTP tree.
  An escaped slash (`%2F`) stays inside its segment, as in an operation's path.
  Trust rules take the same globs. The first route that matches a request
  decides it, and a request to an API's host that no route matches is refused.
  Paths of one host can thus take different schemes, or none.
- **A client authenticates to the proxy with a secret of its own.** Each remote
  has one client secret per API. The daemon makes it when it is missing, and
  keeps it in the backend Secret Service. On a route with a scheme, the client
  sends its secret in that scheme, as the whole credential of a Bearer or
  `token` header or as a Basic password. A request whose secret is missing or
  wrong gets 401 before any approval, with a challenge that makes git ask its
  credential helper. The forwarded port on a remote is open to every user
  there, and the client secret is what keeps the other users out. A secret per
  API limits a leak to one API.
- **The proxy loads its credentials at a remote's first request.** (Amended
  2026-12-13: the daemon loaded the APIs' CAs and the client secrets once at
  start, and a backend that was not ready then left the proxy off until a
  restart by hand.) Each remote's proxy socket opens at start. The APIs' CAs
  and a remote's client secrets load at the remote's first request, and each
  later request tries again until they load. Until then a request gets 503.
  A backend that is missing at start thus behaves like one that goes away
  later.
- **The upstream request is derived, not edited.** Once the request is
  approved, the proxy sends a copy of it whose `Authorization` header holds
  the upstream secret in the route's scheme. A Basic header keeps the user
  name that the client sent. The proxy reads the upstream secret from the
  backend per request, so a locked backend still stops it. A request on a
  route with no auth goes on as it came. The proxy sends an API's host only
  HTTPS requests, and it never follows a redirect, so the upstream secret
  reaches no other host.
- **The backend items are named by the dispatcher.** An API's CA, its
  upstream secret and each remote's client secret are items with the
  attributes `application: secrets-dispatcher`, a `purpose`, the API's name
  and, for a client secret, the remote's name. (Amended 2026-12-13 by
  ADR 0022: the attribute `client` holds the client name, `remote:<name>`.)
- **Endpoints that mint credentials are denied by trust rules**, with an `http`
  matcher on their operation, like any other request.
- **An API's upstream secret is provisioned in the backend outside the
  proxy.** A remote never logs in: a login such as `gh auth login` gets its
  token from an endpoint that mints credentials, which the proxy denies, and
  the token would land on the remote. The token is stored on the daemon's host
  instead, by hand or by the API's own client run there without the proxy,
  such as `gh auth login`, which keeps it in the keyring. An API may name that
  item in place of the dispatcher's own, and then shares one token with the
  client. The remote gets only its client secret, for example in `GH_TOKEN`.
- **Each request on a route is an `http_request` approval request**, once it
  authenticates and is one of the API's declared operations. Trust rules match
  it on client, API, operation and parameters, and approve, deny or leave it
  to the user, as for other request types (ADR 0019).
- **The approval shows the request as the operation that it is** (ADR 0019),
  with no generic view. Decoders exist per protocol, not per service: GraphQL
  (operation and variables) and git smart HTTP (the refs a push updates). A
  decoder knows a request by the path that the server dispatches on, not by
  the body's shape.
- **The proxy can run without a desktop.** A daemon on a server then runs on
  rules alone, and a request no rule approves is denied.

## Consequences

- A remote client never holds the credential, so it can neither keep it nor
  use it outside the proxy.
- Each client must trust the CA of each API it uses and send its traffic
  through the proxy. A client that ignores name constraints would trust the
  CA for any host. Clients that pin certificates cannot be proxied.
- A request with a large body, such as a git push, is buffered until it is
  approved.
- An API that takes its token somewhere other than the `Authorization` header,
  such as in the query, cannot be proxied until a route can declare that
  place. That place must be one that the host never echoes.
- Schemes that sign each request (AWS SigV4) or trade a credential for another
  (a GCP service account for an access token) need code of their own, one per
  scheme.
- The proxy hides credentials but does not confine the client. A client can
  still send data to any host it can reach.
- An expired or revoked upstream secret is provisioned again on the daemon's
  host, and the remotes need no change. A leaked client secret is revoked by
  deleting its item. (Amended 2026-12-13.) The daemon makes a new one at the
  remote's first request after the daemon's next start.

## Alternatives considered

- **Capturing a minted token.** The proxy could let a login's token endpoint
  through with approval, store the token from the response in the backend,
  and hand the remote its client secret instead. A login on the remote
  would then work. It needs code that rewrites responses, one per service, so
  provisioning on the daemon's host was chosen instead.
