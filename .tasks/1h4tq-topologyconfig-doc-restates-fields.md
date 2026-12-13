---
status: todo
tags: [refactor, config, restated-code]
---
# TopologyConfig's doc reads its two fields back

## Goal
`internal/config/config.go:226-227`: "The bus the daemon forwards requests to,
and the buses where it serves clients (ADR 0001)" restates `Upstream` and
`Downstream`. Found by unsmell run 20261213-233437 (b2-8).

## Next
State the ADR 0001 decision the type embodies (one upstream, many downstream
buses) with the cite, or keep only the cite.
