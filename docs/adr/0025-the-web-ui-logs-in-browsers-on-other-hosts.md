# ADR 0025: the web UI logs in browsers on other hosts

Date: 2026-12-11 · Status: accepted (amended 2026-12-15: it was "approve from a
remote device", with a device session restricted to answering requests and a
UI mode of its own; it is now one web UI and one kind of session for every
browser; amended 2026-12-16: the session that answers gets no ended push,
its worker shows nothing for a request that its page answered, and a created
push carries the target and the requester's processes)

## Context

The dispatcher runs on the host that holds the secrets and the signing key. Two
kinds of other machine take part, and they are separate axes:

- **Requesters on other hosts.** A requesting host asks for a secret, a
  signature or a proxied call over its own tunnel or socket
  ([ADR 0003](0003-remote-clients-identified-by-their-tunnel.md),
  [ADR 0011](0011-remote-signing-through-per-remote-sockets.md),
  [ADR 0014](0014-http-credential-proxy.md)). It can submit, never approve.
  This exists.
- **Approvers on other hosts.** Today every surface runs on the dispatcher's
  host ([ADR 0007](0007-approval-surfaces.md)). When the user is away from it,
  a request waits until it expires. The web UI opened in a browser on another
  host, such as a phone, would let the user answer from wherever they are.

A browser logs in today with `secrets-dispatcher login`
([ADR 0006](0006-api-auth-cookie-and-login-token.md)): the CLI reads the master
token, mints a one-use login token, and opens the login URL in a browser on the
same host. The session it gets lives in the daemon's memory, so a restart logs
every browser out. Nothing logs in a browser on another host.

## Decision

**The web UI also listens on an HTTPS address that the admin names, such as a
tailnet address. A browser on another host logs in by a QR code of a one-use
login URL. Every browser session, local or remote, is the same kind: named,
stored, listed and revocable, and it can do the same things wherever it was
opened.**

- **A second listener, off by default.** When the config names it, the
  dispatcher serves the web UI and the API's browser endpoints on one more
  address, over HTTPS, with a certificate and key whose files the config
  names, since phones need a secure context and a certificate they trust
  (`tailscale cert` writes such files). Which address, and who can reach it,
  is the admin's choice; the dispatcher does not judge it. The dispatcher
  reads the certificate once, at start, so a renewed certificate takes effect
  after a restart. The UI is the same on both listeners. The HTTPS one serves
  only the routes that browsers use, so it takes no new signing request and
  neither session route that needs the master token. The daemon names the
  HTTPS listener's URL by the certificate's first DNS name, since that is the
  name a phone can verify. `login --remote` asks the running daemon for that
  URL, so the CLI never reads the certificate.
- **One kind of session.** Every browser session is named at login, stored in
  a SQLite database in the state directory, and outlives a restart. The
  database holds a hash of each session's cookie, never the cookie. A session
  expires after a configured idle time, a day by default. An open WebSocket
  does not count as a use of its session, so a page that only listens still
  expires. A session that expires closes its WebSockets at most one ping period
  later.
  `secrets-dispatcher sessions list` lists the sessions and
  `sessions revoke <name>` ends one, closing its open WebSockets at once. The
  cookie is `HttpOnly` and `SameSite=Strict` as in ADR 0006, and `Secure` on
  the HTTPS listener.
- **Login differs only in how the URL reaches the browser.** `login` opens the
  URL on the local listener in a local browser, as today.
  `login --remote <name>` prints a QR code of the URL on the HTTPS listener
  for another host to scan. Either URL holds a one-use code that expires in
  minutes and dies on first use.
- **A session cannot make sessions.** Minting a login URL and revoking a
  session need the master token, which only the CLI on the dispatcher's host
  reads. So a browser session, local or remote, can answer requests and manage
  temporary rules as the web UI does today, but never log in another browser
  or revoke one.
- **A passkey logs a known session back in.** At login the browser may
  register a passkey, and the dispatcher keeps its public key with the
  session's name. When the session has expired, the passkey starts a new
  session under that name without a new QR code. A passkey never approves a
  request by itself.
- **Web Push tells the browser.** The web UI registers a service worker and a
  push subscription with its session. A subscription belongs to the session's
  browser and ends when the session is revoked, expires, or a new login takes
  its name. The VAPID key pair is made once and kept in the state directory,
  since each subscription is bound to its public key and a new key would
  orphan every subscription. When a request is created, the dispatcher sends
  an encrypted Web Push message (VAPID, RFC 8291), so the push service sees
  only ciphertext and timing. The message carries the request id, its action
  ([ADR 0021](0021-a-request-is-subject-action-target-description.md)), its
  target and the requester's processes by name, and no description, since the
  description can hold more than a locked screen should show. It waits for
  the notification delay, as a desktop notification does. When the request
  ends, the dispatcher sends the ended push to every session but the one that
  answered. A push service that answers 404 or 410 has dropped the
  subscription, so the dispatcher drops it too. It drops only the subscription
  whose endpoint failed, so a subscription that the session set while the push
  was in flight stays. Considered: an ntfy-style topic, which needs an extra
  server or app and sees the text unless encrypted separately; and keeping the
  page open, which works today but phones suspend background tabs.
- **The notification answers the request.** A service worker shows each
  pushed request as a notification with Approve and Deny actions, since a
  D-Bus client gives up after about 25 seconds and opening the page often
  takes longer. An action posts the verdict with the session's cookie, as the
  page does, so it is that session's answer. Tapping the notification opens
  the request in the web UI. An action that fails opens the request too, for
  example when the request has ended or the session has expired, so the page
  can say why. While a browser takes pushes, its page shows no notifications
  of its own, so a request is not announced twice.
- **An ended request says so before its notification closes, except in the
  session that answered it.** That session gets no ended push, because its own
  answer closes the notification. The worker closes it on a notification
  action, and the page closes it after an answer given there. In every other
  session, the ended push replaces the notification with one that says the
  request ended.
  Browsers police pushes that show nothing. Firefox checks 3 seconds after
  each push whether the site shows a notification. It allows a site 16 pushes
  after which none shows, and then drops the subscription. While a tab of the
  site is open, each push that arrives restores all 16. Closing the
  notification at once used two of the 16 per request, since the ended push
  had closed it by the time of the first push's check. Firefox's source and a
  test on 2026-12-15 confirm this. So every close of a request's notification
  waits for Firefox's check of its push. The page's close waits too, because
  the session that answered gets no ended push to show at the check. Chrome
  checks when the worker finishes handling the push, and the worker closes the
  notification after that too. Considered: polling the request from the
  worker, which a browser stops within a minute of the push. A created push
  may arrive after the page answered its request, and no ended push comes to
  close its notification. So the page records each request that it answers, in
  IndexedDB. A record lasts until its request expires, since a created push
  lives that long. The worker shows nothing for a created push of a recorded
  request. Firefox allows that while a tab of the site is open, since each
  push then restores all 16. Chrome allows it while a tab of the site is the
  visible tab of its window, or while a notification of the site already
  shows. Otherwise Chrome spends the site's budget for such pushes, and once
  that runs out it shows its own notification that the site updated in the
  background.
- **The service worker is one classic script.** It is built apart from the
  page, since a shared build gives it chunks to import, and only a module
  service worker can import a chunk. Module service workers are newer than the
  browsers that the web UI supports
  ([ADR 0013](0013-web-ui-browser-floor-es2025.md)). The worker
  also accepts a "click" message that a test posts to it, in every build. The
  message grants nothing new, since any page of the same origin can already
  post a verdict with the cookie. The end-to-end tests can then run the build
  that ships.
- **History names the session.** An answer given in the web UI is recorded
  with `by` of kind `user`, surface `web`, and the session's name
  ([ADR 0016](0016-approval-request-model-for-frontends.md)). The log line
  carries the same name.

## Consequences

- A compromised remote browser can approve any request while its session
  lives, and read requests' metadata and the history. It cannot read a
  secret, since no endpoint returns one, nor the master token, nor log in
  another browser. Revoking its session ends that.
- Whoever holds a phone whose browser is logged in can approve a request from
  its notification, even while the phone is locked, since a web page cannot
  require an unlock for a notification's action. The docs say to hide the
  browser's notifications on the lock screen for a user who does not want that.
- A stolen cookie is as good as the session until it is revoked or sits idle
  for its idle time.
- A requesting host is never made an approver by this. Its socket still serves
  no approval endpoint. Logging in a browser that runs on a requesting host
  would undo ADR 0011's split, and the dispatcher cannot tell; the docs must
  say not to.
- Web Push makes the dispatcher's host reach out to the browser's push
  service. A user who does not want that keeps the page open instead.
- The dispatcher must be reachable for an approval to arrive. Nothing is
  queued, as in ADR 0003.
