---
status: todo
tags: [approval, refactor, garbled-sentence]
---
# Decider.variant's doc elides its noun

## Goal
`internal/approval/decision.go` (~:42), `Decider.variant` reads "The zero value's is an empty otherDecider.", which has to be read twice. Done when it reads "Returns the decider, or an empty otherDecider for the zero Decider."

Found by unsmell run 20261216-002038 (finding b1-10).
