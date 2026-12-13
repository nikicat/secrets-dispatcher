---
status: todo
deps: [T5bh87]
tags: [approval, api, web, refactor, duplication]
---

# The Secret Service requests share one payload

## Goal

get_secret, unlock, write and delete each wrap Secret Service objects, and
differ only by their type, operation and action. They become one
`SecretPayload`, so the seven `Payload` methods are written once, not four
times. Done when `GetSecretPayload`, `UnlockPayload`, `WritePayload` and
`DeletePayload` are gone and every check passes.

## Decisions

- One struct: an unexported verb (read, unlock, write, delete) and
  `Objects SecretObjects`. A table maps each verb to its `RequestType`,
  `OperationName` and action. No switch on the verb.
- The proxy builds payloads with `ReadSecrets(objs)`, `UnlockSecrets(objs)`,
  `WriteSecret(o)` and `DeleteSecret(o)`. The API's decoder takes the verb
  from the record's `type`, as `payloadDecoders` picks a struct today.
- Wire: write and delete send `objects`, a list of one, in place of `object`.
  The web's four payload interfaces become one, and the `data.object` case in
  `payload.ts` goes.
- The union stays a record `type` plus `data` decoded by a table: Go has no
  better built-in, and protobuf's `oneof` would bring a schema and codegen.

## Ruled out

- Merging search, ssh_sign, gpg_sign or http_request in too: their data
  differs.

## Next

Write `SecretPayload` and its table in `internal/approval/payload.go`, then
move the callers in `internal/proxy` and the type check in
`manager.go` (`dropsChromeDummyWrite`).
