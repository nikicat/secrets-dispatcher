---
status: todo
deps: [T5bh87]
tags: [approval, httpproxy, refactor]
---

# Every operation's text is a template, rendered when the request is created

## Goal

Part of Tf02ak. Today the text of secret, ssh and gpg requests is Go code in
`internal/approval/text.go`, while an HTTP operation's is a template in the
config. Every operation (ADR 0020) gets `action`, `target` and `description`
templates, and the manager renders them once, when the request is created,
and stores the result on the request. Done when `Payload` has no `Action()`,
`Target()` or `Description()`, the HTTP payload has no `Act`, `Tgt` or `Desc`,
and the text that `text.go` writes today comes from the templates.

## Decisions

- Built-in operations (`secret.read`, `secret.unlock`, `secret.write`,
  `secret.delete`, `secret.search`, `ssh.sign`, `gpg.sign`) take their
  templates from an embedded YAML, checked by templatecheck as the presets
  are. Not overridable from the config until someone asks.
- A template reads the operation's parameters and shown fields, so secret and
  gpg payloads expose what their text needs: item labels and attributes,
  author, committer, files, ref updates.
- The rendered text lives on the request, not the payload, so the field and
  method name clash in the HTTP payload goes away, and the unexported-field
  fix that T5bh87 left open is not needed.

## Open

- How the gpg text's logic reads as a template (the committer only when it
  differs, "Files (n)", one line per ref update), and whether it stays clear.
- Where the rendered text sits on the request with T7xkmf's renames.
