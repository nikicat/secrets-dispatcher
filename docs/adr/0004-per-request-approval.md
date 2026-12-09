# ADR 0004: Approve per request, with a short approval cache and time-boxed temporary rules

Date: 2026-02-06 · Status: accepted

## Context

gpg-agent and the keyrings authorize at the key or collection level: one unlock
or one pinentry opens everything behind it, and a second requester can
piggyback on the first approval. Prompting for every single access, on the other
hand, trains the user to click approve without reading.

## Decision

- **Every access is a separate request.** Approving one secret authorizes only
  that request, apart from the short cache below. Calls that reveal no secret,
  such as SearchItems and Unlock, skip the prompt
  ([ADR 0018](0018-calls-that-reveal-no-secret-skip-the-prompt.md)).
- **A recent approval answers the same sender again.** For `approval_window`
  (default 5s), approving an item, or creating it, also approves later requests
  from the same sender for that item. Applications such as browsers and git
  credential helpers read the same secret several times in a burst, and without
  the cache each read would prompt again. Deletes and writes always prompt. A bulk
  `GetSecrets(items[])` is one request with one prompt, and the cache answers it
  only when every item is cached.
- **A cached approval stays with the bus it was given on.** Each bus numbers its
  senders from the start, so the bus that next takes a client name can have a
  sender with the unique name of an old one. An approval given on one bus never
  answers a sender of another, however late it arrives.
- **Unanswered requests expire** after `timeout` (default 5m) and fail.
- **Temporary rules are opt-in and time-boxed.** Approving with a rule creates
  a temporary rule for the request's requester, operation and parameters,
  lasting as long as the person approving chooses, at most 24h. (Amended
  2026-12-09: the duration was the `auto_approve_duration` setting, which is now
  ignored with a warning.) Durable auto-approval is a
  trust rule in `config.yaml` ([ADR 0005](0005-trust-rules-on-the-process-chain.md)).
- **A rule only extends a yes.** It is made with an approval, or from a request
  that the client cancelled before the user answered: the client timed out, and
  a rule lets its retry pass without racing that timeout again. A denied
  request earns none, since the user said no, and neither does an expired one,
  since nobody answered and there is no decision to extend.
- **A failed signature earns no rule.** A gpg_sign request whose signature
  fails is still approved, so git gets gpg's error, but the user approved a
  signature that never happened. A rule would approve the retries, which fail
  the same way (a wrong key, a locked card), without the user seeing them.
- **Every attempt is logged**, approved, denied or ruled, on stderr, which
  journald keeps when the dispatcher runs as the user service
  ([ARCHITECTURE.md, Audit logging](../ARCHITECTURE.md#audit-logging)).

## Consequences

- A cached approval cannot be reused by another process for a different secret.
- The audit trail has no file of its own; it lives where the service's stderr
  goes.
