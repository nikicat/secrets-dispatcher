---
status: todo
deps: [Tg1j87]
tags: [proxy, adr-0014]
---
# Decode GraphQL and git smart HTTP in the approval and in trust rules

part of Tjk1e0

## Goal
The approval shows a GraphQL request as its operation and variables, and a `git-receive-pack` push as the refs it updates (old → new, ref name).
Trust rules match on what the decoders find, through per-protocol fields of the `http` matcher, since method, host and path cannot tell a GraphQL query from a mutation (both `POST /graphql`) or one pushed ref from another. For example `http: {host: api.github.com, graphql: {operation: query}}`, and a git field that matches the refs a push updates, such as `refs/heads/main`. A field for one protocol matches no request of another, as the payload matchers do.
