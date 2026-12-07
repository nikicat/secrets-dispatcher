---
status: todo
deps: [T96fpt]
tags: [proxy, adr-0019]
---
# Fill and refine an API's operations from its published specs

## Goal
ADR 0019. Generate the first `operations` of an API from its OpenAPI description or GraphQL schema (GitHub publishes both, Slack OpenAPI), and check the config against newer specs from time to time, reporting operations that are new, changed or gone.
