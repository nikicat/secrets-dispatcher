---
status: todo
tags: [notification, approval, refactor, if-forest]
---
# A notification's icon comes from a switch on the request type

## Goal
`notificationIcon` (`internal/notification/handler.go`) switches on
`approval.RequestType`. That is a kind switch, and it mixes three axes with no
recorded reason: writes and deletes warn, every HTTP request gets one icon, and
gpg_sign gets its own icon while ssh_sign falls to the default. Found by
unsmell run 20261210-143329 (b1-3).

## Next
Decide the axis, then give each payload variant a method for it:
- An `Effect` (recommended): reveals a secret, changes data, signs with a key,
  or reveals nothing. The notification maps an effect to an icon.
- How an HTTP request is classed: each operation declares its effect, or every
  HTTP request counts as a change until declared.
- Whether the visible changes are acceptable: ssh_sign would get the signing
  icon, and HTTP requests would lose `network-transmit`.
- Where it is recorded: a new ADR, or an amendment to ADR 0016.
