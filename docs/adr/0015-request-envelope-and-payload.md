# ADR 0015: a request is a shared envelope plus one payload per kind

Date: 2026-11-27 · Status: accepted

## Context

The dispatcher approves several kinds of request: Secret Service calls (read,
write, delete, unlock, search), SSH signing, gpg signing, and later HTTP
requests ([ADR 0014](0014-http-credential-proxy.md)). They share their approval
lifecycle and little else. One request type tried to hold all of them, so its
fields mean different things for different kinds. An item's `Path` is a D-Bus
object path or an SSH key's fingerprint, and a gpg or search request's item has
only a label. A request's `Type` sits beside a payload it can disagree with,
and a trust rule has fields that "match no other type of request".

A request with no payload of its own cannot work either. What the user is shown,
what a rule matches and what an approval can cover differ by kind.

## Decision

**A request is a shared envelope plus exactly one payload, whose kind is the
request's type.**

- **The envelope is what every kind shares:** the id, the sender and the claim
  of its bus, the times, the pending and expiry lifecycle, the resolution and
  history, and how observers and notifications hear of it.
- **Each kind owns its payload.** A Secret Service request names the objects it
  is about, each with its path, collection, label and attributes. A search
  names its attributes. An SSH sign names the key and the host. A gpg sign
  names what it signs. An HTTP request names the request.
- **The shared code asks a payload only what it needs:** what to show the
  user, whether an approval of it can be cached and under which key, and how it
  is written to the API. Only Secret Service objects are cached
  ([ADR 0004](0004-per-request-approval.md)).
- **A trust rule matches each kind through that kind's matcher**
  ([ADR 0005](0005-trust-rules-on-the-process-chain.md)). The rule YAML keeps
  `secret` and `search_attributes`, and each kind's matcher reads only its own.
  A rule is refused at load when its `request_types` name a kind its `secret`
  or `search_attributes` does not fit, or when it sets both. (Amended
  2026-11-28: this bullet said no rule holds a field that a kind ignores.)

## Consequences

- A request's type comes from its payload, so a mismatched pair cannot be
  built.
- A new kind, such as the HTTP proxy's, adds a payload and its matcher without
  changing the envelope.
- The API carries the payload by kind, as a request's `data`, instead of fields
  that only some types fill. Frontends read it only for custom handling of a
  kind ([ADR 0016](0016-approval-request-model-for-frontends.md)). (Amended
  2026-12-05: this bullet said the CLI and the web UI carry the payload by kind
  too.)
