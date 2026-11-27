---
status: todo
tags: [refactor, approval, api, web]
---
# A request is an envelope plus one payload per kind

## Goal
Requests follow ADR 0015: the shared envelope, and one payload whose kind is
the request's type. Done when none of these exist any more:

- `approval.ItemInfo` (internal/approval/manager.go) as one type for every kind.
  Its `Path` holds a D-Bus path or an SSH fingerprint, the ssh_sign destination
  rides in a made-up attribute, and gpg_sign and search items hold only a
  Label. A Secret Service payload carries `SecretObject`s instead, which is
  proxy's `secretObject` (internal/proxy/handler.go) moved into approval. The
  SSH payload carries its key (fingerprint, destination, label).
- `Type` beside `Payload` on `RequestInfo`: the type comes from the payload.
  This takes in task 9pz0t, whose notes list the wire records it reaches
  (api.RequestRecord, cli.RequestRecord, the TS RequestRecord).
- `TrustRule` fields that only some kinds read (`Secret`, `SearchAttributes`,
  "a rule that sets it matches no other type"): each kind matches through its
  own matcher (ADR 0005).
- The approval cache keying on `ItemInfo.Path` for every kind. Only Secret
  Service objects are cached (ADR 0004).
- `ItemInfo.Collection` and `Path` being two fields that can disagree, which
  `api.ItemInfo.item()` reads separately from the wire. A `SecretObject` holds
  both, built once from a parsed path (2026-11-26 unsmell run, r1-8).

## Decisions
- Split by kind, not a payload-free request. The kinds share the approval
  lifecycle, but what is shown, matched and cached differs. (User, 2026-11-27,
  during the xkve4 unsmell run.)

## Next
Design the payload interface (display, cache key, JSON, rule matcher), then
move one kind at a time, starting with ssh_sign, the smallest.
