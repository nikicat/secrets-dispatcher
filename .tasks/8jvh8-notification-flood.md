---
status: todo
tags: [notification]
---
# A burst of requests floods the desktop with notifications

## Goal
The user never sees a flood of notifications, whatever a client sends. Today each of these shows its own notification:

- every pending approval, after the grace period;
- every "timed out, auto-approve?" follow-up of a cancelled request;
- every refused HTTP request (ADR 0019). Each new refusal replaces the previous refusal's notification, so only one is on screen. A burst of 1000 is still 1000 Notify and Close calls, and the notification flickers.

Repeated requests of one kind, such as the same refused operation or the same secret asked many times, should fold into one notification that says how many there are. Done when a test sends a burst of each kind and the notifier shows a bounded number of notifications, with every pending request still reachable from one of them.

## Decisions
- The handler never reads `NotificationClosed` (`DBusNotifier.ClosedEvents` has no consumer), so it cannot tell when the user dismissed a notification. A design that waits for a dismissal needs that first.

Related: Thaxg6 (GNOME evicts the oldest past 3 per app), Tkkqqz (one method to show and track a notification), Tfb9e1 (re-showing a notification after an open click), Tbej8r (notification text per operation).
