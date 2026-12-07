---
status: todo
tags: [proxy, adr-0019]
---
# An API declares its operations; approvals and rules use them

part of Tjk1e0

## Goal
ADR 0019. `http_apis[].operations` declares each operation: a name, a `request` (method, host, a path template whose `{name}` segments are parameters, at most one protocol field) and `show` (the body fields its approval shows). Each request on a route resolves to one operation and its parameters. The approval shows the API, the operation, its parameters and its `show` fields, and no generic method/URL/body view. A trust rule matches an `http_request` by `api`, `operation` and `params` only; a parameter with several values follows ADR 0005 (approve every, deny any).

## Decisions
- The catalog lives in the user's config for now; a later split separates distributed prefilled operations from the user's own (ADR 0019).
- The draft config shape is the ADR 0019 example; the rule shape is `http: {api: github, operation: git.push, params: {owner: alice, ref: "refs/heads/feature/**"}}`.

## Next
Replace `approval.HTTPRequestPayload`'s generic view and `HTTPMatcher`'s method/host/path globs with the operation and its parameters; parse path templates in config.
