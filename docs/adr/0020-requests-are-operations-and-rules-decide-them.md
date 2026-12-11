# ADR 0020: every request is an operation, and one kind of rule decides it

Date: 2026-12-07 · Status: proposed, amended by
[ADR 0024](0024-every-operation-writes-its-text-from-templates.md)

Amends [ADR 0004](0004-per-request-approval.md),
[ADR 0005](0005-trust-rules-on-the-process-chain.md),
[ADR 0015](0015-request-envelope-and-payload.md) and
[ADR 0019](0019-proxied-requests-are-declared-operations.md).

## Context

Three things let one decision cover more than one request, each in its own
terms:

| | Trust rule | Temporary rule | Approval cache |
|--|--|--|--|
| Comes from | `config.yaml` | an approval with a rule, or a cancelled request (ADR 0004) | any approval |
| Selects requests by | matchers with globs | scopes with exact values | sender and item |
| Decides | approve, deny, ignore | approve | approve |
| Lasts | until the config changes | time-boxed (ADR 0004) | a short time |

A scope is a matcher whose values are exact, and the code says so twice: each
request type has a matcher and a scope, each with its own way to check a
request. Neither can be defined without the other's implementation.

Each request type also carries a payload of its own shape (ADR 0015), so a
rule needs a matcher per type. ADR 0019 gave HTTP requests a common shape, an
operation with parameters, and only HTTP has it.

## Decision

- **Every request is an operation with a value for each of its parameters.**
  The dispatcher declares the operations of the Secret Service, the SSH agent
  and gpg signing, as an API declares its own (ADR 0019). For example,
  `secret.read` takes the collection, the label and the attributes of the item,
  and `ssh.sign` takes the key and the host. The terms are in
  [ARCHITECTURE.md, Terms](../ARCHITECTURE.md#terms).
- **A rule is a decision about the requests whose requester, operation and
  parameter values it names.** A value is a glob. A parameter with several
  values follows ADR 0005: an approve rule needs every value to match, and a
  deny rule any one. The requester is matched as ADR 0005 says, by client and
  process chain.
- **A rule has an origin and may expire.** A rule in `config.yaml` lasts until
  the user removes it. An approval with a rule, or a cancelled request, makes a
  rule from that request, with its requester's executable and its exact
  operation and parameter values, which expires as ADR 0004 says. It leaves
  out the item and its label, since a client that retries a write creates the
  item anew. The two differ only in where they come from and how long they
  last, so in the code a config rule and a made rule each wrap the same
  decision, and they are listed apart.
- **The approval cache is a rule that every approval makes.** Approving a
  read or a create of an item makes a rule that approves the same item for the
  same requester for `approval_window`, as ADR 0004 says. Its requester is the
  one bus connection that sent the request, so a rule's requester may name a
  connection, beside an executable or a process chain. Like the cache, such a
  rule answers only on the bus it was made on. In the code it stays a small
  type of its own, one item for one connection, since it never needs a glob,
  never shows, and its hits record nothing.
- **Scopes go.** The per-type scope and matcher pairs become one matcher of
  operation and parameters, and a temporary rule is a rule.

### Parameters

- Each attribute of an item, and each attribute that a search names, is a
  parameter of its own, `attributes.<key>`.
- A parameter is a detail that a rule needs to tell requests apart. The rest
  only shows in the approval, as ADR 0019's `show` does for an HTTP body:
  - a secret operation has `item`, `collection`, `label` and the attributes;
  - `secret.search` has the attributes that it names;
  - `ssh.sign` has `key`, the key's fingerprint, and `host`;
  - `gpg.sign` has `repo` (split by kind in ADR 0024);
  - an HTTP operation has its API's path parameters, and a git push has `ref`.
- A request that names several secrets, or pushes several refs, has one value
  per secret or ref.

## Consequences

- The `secret`, `search_attributes` and `http` keys of a trust rule give way to
  `operation` and `params`, so configs need migrating.
- The web UI, the API's JSON and the stored temporary rules change shape.
- ADR 0019's catalog of HTTP operations becomes one source of operations among
  several.
