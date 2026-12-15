---
status: todo
tags: [presets, web, notification]
---
# A GitHub GraphQL query is titled by what it reads

## Goal
The catch-all `graphql.query` operation in `docs/presets/github.yaml` (the
`{query: "*"}` entry) has no action or target, so the web shows its
operation name, `github.graphql.query`, as the title. That says nothing about
which data the query reads. Give it an action and a target taken from the
query: its root fields (`viewer`, `repository(owner, name)`, …) or its
`operationName`. Done when such a request is titled by what it reads, with
the operation name only as a detail.

Related to Tf02ak (subject, action, target and description).
