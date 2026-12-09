---
status: todo
tags: [notification, config]
---
# Each operation's notification text comes from a template in the config

## Goal
A desktop notification shows what the user needs to decide on a request and
leaves out the rest. Today it shows low-value details and misses the ones that
matter. The body is built in `internal/notification/body.go` (`formatBody`):
the payload's `Summary()` plus the process chain or the sender header. For an
HTTP operation, the summary is its name and the `show:` fields
(`internal/httpproxy/operation.go`).

Done means each operation can set its own notification template in the
config, such as `notification: "Post to {channel}: {text}"` beside `show:` for
the HTTP APIs, and the secret, signing and HTTP request kinds each get a sane
default. A default with no template behaves as today, or better.

## Open questions
- Which fields a template may name: the operation's request fields, the
  remote or client, the process chain, the matched rule.
- One template, or one each for the summary and the body.
- Escaping: every client-controlled value is escaped for notification markup
  (ADR 0007), so the template engine must escape the values it fills in, not
  the template itself.
- Whether the web UI's request summary uses the same template (see T75jjt).

## Next
List what a notification shows today for each request kind, mark what is
noise and what is missing, then propose the template syntax and defaults.

## Related
- Tnzb1p (PR #31) changes what an approval notification shows.
- T8jvh8: folding a burst into one notification changes its text.
