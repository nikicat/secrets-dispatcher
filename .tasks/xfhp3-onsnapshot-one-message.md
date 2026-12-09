---
status: todo
tags: [web, refactor]
---
# onSnapshot takes nine positional fields of one message

## Goal
web/src/App.svelte's onSnapshot callback (wired in web/src/lib/websocket.ts) takes reqs, cls, hist, ver, cRules, mRules, signers, aaDuration and notifDelay: the fields of one WSSnapshotMessage, with adjacent same-typed arrays easy to transpose.

## Next
onSnapshot(snapshot: WSSnapshotMessage), and App reads its fields by name. Found by unsmell run 20261209-020107 (b3-7).
