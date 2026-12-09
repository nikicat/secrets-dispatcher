---
status: todo
tags: [web, refactor]
---
# localStorage settings are spelled by hand at reader and writer

## Goal
`web/src/App.svelte` reads and writes three settings in localStorage by hand. Each key is written twice: `"configRulesOpen"` (:48, :276), `"timeFormat"` (:52, :89) and `"notificationsEnabled"` (:55, :97). Their values are written twice too: `"true"`/`"false"` (:48, :55, :98, :276) and `"absolute"`/`"relative"` (:52, :90). The two flags also default differently: `=== "true"` versus `!== "false"`. The tests `web/tests/timestamp.spec.ts:85-94` and `web/tests/notifications.spec.ts:237-259` spell the keys a third time. Done when each key and its encoding is written once, and the tests use the same constants.

## Next
A small helper in `web/src/lib/`, such as `storedFlag(key, default)` returning get/set, and a `storedChoice` for `"absolute" | "relative"`. Found by unsmell run 20261209-140551 (s-5).
