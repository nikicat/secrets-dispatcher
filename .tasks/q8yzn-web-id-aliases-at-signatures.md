---
status: todo
tags: [web, refactor]
---
# Web handlers take string where types.ts already names the value

## Goal
`web/src/lib/types.ts` has `RequestID`, `RuleID`, `Timestamp` and `Path`, but these are typed `string`:
- `RequestID`: `focusRequestId` (`web/src/App.svelte:59`), the `pendingNotifications` keys (:68), `cancelPendingNotification(id)` (:78), `handleAutoApprove(requestId)` (:317), and `onAutoApprove` in `web/src/lib/HistoryEntry.svelte:28`;
- `RuleID`: `handleDeleteRule(ruleId)` (:326);
- `Timestamp`: `formatRelativeTime`, `formatAbsoluteTime`, `formatTime` (:279, :303, :311), `formatRuleExpiry(expiresAt)` (:341), and the `formatTime` prop in HistoryEntry.svelte:26;
- `Path`: `basename(path)` (:335).

Done when those signatures use the aliases.

## Next
One edit. If T2r1fm lands first, the Timestamp ones take `Date` instead. Found by unsmell run 20261209-140551 (s-6).
