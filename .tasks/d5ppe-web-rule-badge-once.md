---
status: todo
tags: [web, refactor]
---
# A rule's badge is built twice in App.svelte

## Goal
`web/src/App.svelte` builds a rule's badge twice, for made rules (:498-499) and for config rules (:783-785): the class `rule-action--{rule.action}` and the label `rule.operation?.join(", ") ?? "All"`. Done when the badge is written once.

## Next
Either `ruleOperations(rule)` beside `ruleProcess` in `web/src/lib/payload.ts`, or one `ruleBadge` snippet used by both lists. Tpmnpy (request type badge) and Tfnry9 (shared badge styles) are about the request badge and its CSS, not this label. Found by unsmell run 20261209-140551 (s-7).
