# ADR 0018: calls that reveal no secret skip the prompt

Date: 2026-12-06 · Status: accepted

Records decisions taken in February and March 2026 (commits `698acc1`,
`9750410`, `ab8886e`, `af859ec`), which no record covered.

## Context

[ADR 0004](0004-per-request-approval.md) makes every access a separate request.
Taken literally, that prompts for calls that give the caller no secret:

- **SearchItems**, on the service and on a collection, returns object paths.
  The attributes it searches by are readable without a prompt through the items'
  Properties anyway. When it prompted, one `secret-tool lookup` asked three
  times.
- **Unlock** changes the backend's lock state and returns object paths.
- **Chrome's keyring probe.** Chrome calls CreateItem with the attribute
  `xdg:schema: _chrome_dummy_schema_for_unlocking` only to learn whether the
  keyring is unlocked. Forwarded, each probe adds an item to the backend, which
  for gopass is a commit in its git repository, and each one prompts.

## Decision

- **SearchItems and Unlock go upstream without a prompt.** The dispatcher's
  prompt gates the reads, not the backend's lock state, so each read that
  follows a search or an unlock still prompts.
- **Trust rules still apply to them.** A matching `deny` or `ignore` rule
  refuses the call ([ADR 0005](0005-trust-rules-on-the-process-chain.md)), and
  every call is recorded in History like a prompted one.
- **Chrome's probe write is dropped without asking.** The proxy reports success
  to Chrome, forwards nothing, and records the request in History as ignored.
  It is on by default, and `ignore_chrome_dummy_secret: false` turns it off.

## Consequences

- A process can list which items exist and what attributes they have without
  the user being asked. It still cannot read a secret.
- An app that relies on a write with Chrome's dummy schema reaching the backend
  never stores it while the setting is on.
