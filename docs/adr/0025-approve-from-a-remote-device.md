# ADR 0025: approve from a remote device

Date: 2026-12-11 · Status: proposed

## Context

The dispatcher runs on the host that holds the secrets and the signing key. Two
kinds of other machine take part, and they are separate axes:

- **Requesters on other hosts.** A requesting host asks for a secret, a
  signature or a proxied call over its own tunnel or socket
  ([ADR 0003](0003-remote-clients-identified-by-their-tunnel.md),
  [ADR 0011](0011-remote-signing-through-per-remote-sockets.md),
  [ADR 0014](0014-http-credential-proxy.md)). It can submit, never approve.
  This exists.
- **Approvers on other devices.** Today every surface runs on the
  dispatcher's host ([ADR 0007](0007-approval-surfaces.md)). When the user is
  away from it, a request waits until it expires. An approver device, such as
  a phone with a browser, would let the user answer from wherever they are.

The API approves whatever it is asked to, so whoever reaches it can approve
their own access ([ADR 0006](0006-api-auth-cookie-and-login-token.md)). The
master token must never leave the host, and a browser login today needs a local
CLI to mint the one-use login token.

## Decision (proposed)

**An approver device opens the dispatcher's web UI on a separate HTTPS
listener on the user's private network. It is enrolled by a QR code that holds a
one-use login URL, and holds a named, revocable device session that can answer
requests and nothing else.**

- **A separate device listener, on the private network, off by default.** The
  dispatcher adds one more listener for devices only when the config enables it,
  on an address the config names, such as its tailnet address. A user who wants
  every answer given on the dispatcher's host leaves it off. It never listens on a public address. The listener
  serves HTTPS itself, with a certificate and key the config names, since Web
  Push and passkeys need a secure context. It serves the web UI and the
  approval endpoints only: list pending requests, show one, approve, deny, the
  WebSocket, and enrolment. A device answers through the same web UI, with the
  same choices as a local one, temporary rules included. Like a remote's socket
  in ADR 0011, the listener a request arrives on says what it may do: a local
  session cookie or the master token is refused there, and a device session is
  refused on the local listeners. The device session cookie is `Secure`,
  `HttpOnly` and `SameSite=Strict`, as in ADR 0006.
- **Enrolment by a QR code.** On the dispatcher's host the user runs
  `secrets-dispatcher devices add <name>`, or uses the logged-in local web UI.
  It shows a QR code of a login URL on the device listener, with a one-use code
  in it. The device opens it and receives a device session. The code expires in
  minutes and dies on first use, as a login token does.
- **A passkey logs a known device back in.** At enrolment the device may
  register a passkey, and the dispatcher keeps its public key with the device.
  When the device's session has expired, the passkey logs that device in again
  without a new QR code. A passkey never approves a request by itself, and a
  device with a live session needs none.
- **Device sessions are their own kind.** Each is named at enrolment, expires
  after a configured idle time (a day by default), is stored
  in the state directory, listed by `secrets-dispatcher devices list` and in the
  web UI, and revoked by `devices revoke <name>`, which closes its open
  WebSocket at once. A device session is never the master token, cannot mint
  login tokens or pairing codes, cannot enrol or revoke devices, and cannot
  change config rules.
- **A device may be scoped.** `serve.devices[].approves` takes the matchers of
  a trust rule ([ADR 0020](0020-requests-are-operations-and-rules-decide-them.md)),
  such as `client` and the operation. A device sees and answers only the
  requests they match, and all requests when it is unset.
- **Web Push tells the device.** The web UI registers a service worker and a
  push subscription with the device session. When a request a device may
  answer is created, the dispatcher sends an encrypted Web Push message
  (VAPID, RFC 8291), so the push service sees only ciphertext and timing. The
  message carries the request id, its type's label and the requester's name,
  and no description or data, since it can show on a locked screen. The user
  opens the page to read the request and answer it. Considered: an ntfy-style
  topic, which needs an extra server or app and sees the text unless encrypted
  separately; and keeping the page open, which works today but phones suspend
  background tabs.
- **History names the device.** A device's answer is recorded with `by` of kind
  `user`, surface `device`, and the device's name
  ([ADR 0016](0016-approval-request-model-for-frontends.md)). The log line
  carries the same name.

## Consequences

- A compromised device can approve the requests in its scope while it stays
  enrolled, and read their metadata and its history. It cannot read a secret,
  since no endpoint returns one, nor the master token, nor reach the local
  listeners. Revoking it ends that.
- A stolen device cookie is as good as the device until it is revoked or sits
  idle for a day.
- A requesting host is never made an approver by this. Its socket still serves
  no approval endpoint. Enrolling a browser that runs on a requesting host
  would undo ADR 0011's split, and the dispatcher cannot tell; the docs must
  say not to.
- Web Push makes the dispatcher's host reach out to the device browser's push
  service. A user who does not want that keeps the page open instead.
- The dispatcher must be reachable for an approval to arrive. Nothing is
  queued, as in ADR 0003.

## Open questions

- Where does the listener's certificate come from? Tailscale issues one for a
  tailnet name (`tailscale cert`), but a self-hosted control server may not.
- Does the client pairing of task Tr1wkt share this enrolment flow?
