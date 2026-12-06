---
status: todo
tags: [proxy, adr-0014, docs]
---
# TrustRule.Validate's doc misses the upper-case host error

## Goal
`internal/approval/types.go` TrustRule.Validate lists each way it errors, ending with "or when the matcher holds an empty glob". HTTPMatcher.validate now also refuses a host pattern with upper-case letters, which Validate passes on. Make the doc say "or when its payload matcher refuses its own fields", or add the host case. Found by an unsmell re-check (run 20261206-012624, finding r3-1).

## Ruled out
- Also refusing only letters outside character classes: `[A-Z]` in a host glob is unlikely, and refusing it is the safe direction (r3-2).
