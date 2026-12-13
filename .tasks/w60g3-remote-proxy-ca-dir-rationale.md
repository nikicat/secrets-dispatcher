---
status: todo
tags: [refactor, docs, duplicated-knowledge]
---
# REMOTE-PROXY.md repeats ADR 0022's CA directory rationale

## Goal
`docs/REMOTE-PROXY.md:306-307`: "A directory adds to the system's roots, where
SSL_CERT_FILE would replace them." is the rationale ADR 0022 owns (lines 64-65,
and the rejected alternative at 109-110). Found by unsmell run 20261213-233437
(b4-7).

## Next
Drop the sentence from the guide, or replace it with a pointer to ADR 0022.
