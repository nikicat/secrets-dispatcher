---
status: todo
tags: [proxy, adr-0019]
---
# Fill and refine an API's operations from its published specs

## Goal
ADR 0019. Generate the first `operations` of an API from its OpenAPI description or GraphQL schema (GitHub publishes both), and check the config against newer specs from time to time, reporting operations that are new, changed or gone.

## Decisions
- 2026-12-08: Slack's OpenAPI spec (slackapi/slack-api-specs) was archived in 2021 and lacks newer methods. So `scripts/check-presets.py` checks each Slack method against its page at https://docs.slack.dev/reference/methods/<method> instead.

## Next
- GitHub: read the operations from github/rest-api-description (an operationId such as reactions/list-for-issue-comment per endpoint, about 1,000). Report the ones that the preset lacks, and decide which reads github-reads may approve, since some reads are sensitive (secret scanning, the Actions secrets' public keys).
- Refusals so far came one at a time from remotes' gh (rules/branches, issue comment reactions, a repo's installation).

## Related
- T10geh: check-presets.py's spec lookup key, the code this task extends.
- Tbnvbk: Kubernetes operations may come from the cluster's OpenAPI.
