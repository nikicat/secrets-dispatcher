---
status: todo
tags: [proxy, refactor, duplication]
---
# clientTracker watches departures through departureRouter

## Goal
`internal/proxy` has two watchers of NameOwnerChanged: `clientTracker`
(tracker.go), which cancels a client's context when it leaves the session bus,
and `departureRouter` (departures.go), which closes a channel when a prompt peer
leaves either bus. Both subscribe to the same signal and both ask the bus daemon
whether a peer that is new to them has already gone. Done means one type owns
departures and the other builds on it.

## Decisions
- They already share the match rule, `disconnectedBy` and `busPeer.connected`
  (unsmell run 20261212-235451, change c3).

## Next
`clientTracker.contextForSender` cancels its context with
`context.AfterFunc` on `departureRouter.watch(busPeer{conn, sender})`, and
its own signal loop goes. The proxy then builds one router for the session bus
and hands it to both the tracker and the prompter bridge.
