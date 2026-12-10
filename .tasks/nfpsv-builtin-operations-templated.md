---
status: todo
tags: [approval, presets]
---
# The dispatcher's own operations write their text from templates

## Goal
ADR 0024: `secret.*`, `ssh.sign` and `gpg.sign.{commit,tag,push}` write their
action, target and description from templates shipped as a built-in preset, and
`serve.operations` in a config may replace any of them.

## Decisions
- `gpg.sign` splits into `gpg.sign.commit`, `gpg.sign.tag` and `gpg.sign.push`.
  A rule naming `gpg.sign` exactly is read as `gpg.sign.*`, with a warning.
- Client-reported values are `.staged.*`; the client's copy of a signed field is
  never offered to a template (ADR 0008).

## State
The client sends the diff stat (692aa1e). The Go version of the new text
(shortstat line, `target @ subject` head, ADR 0021 line, tests) is in
`.git/adr0024-notification-text.patch`, against 543d890's text.go; take
`StagedChange.String` and its test from there for the `.staged.stat` default.

## Next
Move `textTemplate` out of httpproxy so approval can use it; write the built-in
preset from the Go `describe` methods with the new commit text; swap the head
in `notification/body.go`; then the split.
