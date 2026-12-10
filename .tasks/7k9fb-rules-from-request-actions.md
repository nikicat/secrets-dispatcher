---
status: todo
tags: [rules, ui]
---
# Create and update trust rules from a request's actions

## Goal
Turning a request into a durable rule today means the `secrets-rule` agent skill
or hand-editing `config.yaml`; the UI only offers the temporary "approve and
auto-approve" rule (ADR 0004). Add actions on a request, pending or in history,
that create a durable rule from it or adjust the rule that matched it.

## Next
Decide where the rule is written (append to `config.yaml` and restart, or a
separate rules file the daemon reloads) and which matchers to prefill from the
request (`exe`, per ADR 0005).

## Related
PR #34 (closed as superseded) wrote exact, approve-only grants to a separate
`state_dir/approval-rules.json`. Ideas worth keeping from it:
- the file handling: owner-only mode, no symlinks, a version field, size caps,
  unknown fields rejected;
- exact values only, with no wildcards;
- config deny and ignore win over every learned rule (Tk0dz3).
Not to keep: binding the direct caller's exe alone, which lets any process
that runs the same tool (`secret-tool`) read the secret, against ADR 0005; and
the script path taken from argv, which ADR 0005 calls advisory.
