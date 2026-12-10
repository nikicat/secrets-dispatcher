---
status: todo
deps: [T5bh87]
tags: [httpproxy, proxy]
---
# A GraphQL mutation's object is named from its node id

## Goal
Part of Tf02ak. GitHub's GraphQL mutations (`updatePullRequestBranch`,
`mergePullRequest`, `addComment`, …) name their target only by a node id, such
as `pullRequestId`. So their object cannot be `owner/repo#42` without a lookup.
Before asking for approval, the proxy resolves the id with one
`node(id) { … on PullRequest { repository { nameWithOwner } number } }` query,
sent with the same credential, and the object is built from the answer.

## Next
Decide how an operation declares the lookup (which argument holds the id, and
what query builds the object), and what is shown when the lookup fails.
