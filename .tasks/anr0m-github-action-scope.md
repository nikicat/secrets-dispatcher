---
status: todo
tags: [presets, proxy, adr-0021]
---
# A GitHub approval does not say whether it acts on an enterprise, an org, a user or a team

## Goal
`scripts/check-presets.py` drops the scope suffix ("for an organization", "for the authenticated user") from a generated action so that it fits ADR 0021's 40 characters. So 17 pairs of writes in `docs/presets/github.yaml` share their action, such as `packages.deletePackageForOrg` and `packages.deletePackageForUser` ("Delete package"). The default target joins the path parameters, so only the values tell the approver which one it is. Done when a generated write's approval names its scope.

## Next
Options:
- The script writes a target template that names the scope for the path's first parameter: "org {{.org}}/…", "enterprise {{.enterprise}}/…", "user {{.username}}/…". An action stays as it is.
- Keep the scope word in the action for enterprise, user and team, and drop it only for org and repo. More actions then need overrides to fit.

Found by unsmell run 20261214-141725 (c8).
