---
status: todo
tags: [presets, refactor, httpproxy, duplicated-knowledge]
---

# The deploy-key write shows the whole public key

## Goal

The hand-written `repos.createDeployKey` block in `docs/presets/github.yaml`
shows `key`, the full public key. `scripts/check-presets.py` hides `key` as a
bulk field in every generated write, so the two kinds of entry disagree. A
whole key is too long to check in a prompt. Done when the prompt shows
something a user can check, and both kinds of entry follow one rule.

## Next

Choose one: drop `key` from the block's show list and keep `title` and
`read_only`; or show the key's fingerprint, which needs a template function
that derives it from the shown value.

Found by unsmell run 20261214-180521 (finding b3-18).
