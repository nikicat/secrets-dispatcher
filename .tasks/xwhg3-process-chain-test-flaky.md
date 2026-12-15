---
status: todo
tags: [web, test, flaky]
---
# The process-chain e2e test fails now and then

## Goal
`web/tests/gpg-sign.spec.ts` "process chain rendered when sender has
process_chain" fails about 1 run in 10 in Chromium: the request's card never
appears within 10 s. Seen on master on 2026-12-15 with `--repeat-each=10`, and
once in a full `make test-e2e`. Done when it passes 50 repeats in a row.

## Next
Read the trace of a failing run (`--trace on --repeat-each=10`): whether the
request reaches the page at all, or arrives before the page subscribes.
