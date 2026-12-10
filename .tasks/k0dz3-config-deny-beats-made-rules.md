---
status: todo
tags: [approval, security, bug]
---
# A rule made from an approval beats a config deny

## Goal
`Manager.CheckRules` (`internal/approval/rule.go:399`) checks the rules that
approvals made before the config rules. A temporary approve rule, such as 24h
for any secret of one process, therefore wins over a narrower `deny` or
`ignore` in `config.yaml`. Done when a config deny or ignore decides every
request it matches, whatever rule an approval made.

## Next
- Check the config deny and ignore rules first, then the made rules, then the
  config approve rules. Record the order in ADR 0020.
- Add a test: a made approve rule and a config deny that both match.

## Related
- PR #34 (closed) applied this order to its saved grants.
