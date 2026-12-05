# ADR 0017: frontends translate what they show, and the daemon stays in one language

Date: 2026-12-04 · Status: proposed

## Context

Translation is not a current goal. This record says how it would work, so that
[ADR 0016](0016-approval-request-model-for-frontends.md) does not close the way
to it.

Only a frontend knows its locale. The CLI reads `LANG`, and the web UI reads the
browser's language. The daemon cannot and should not learn either one, so it
cannot translate for a frontend.

The daemon could send message IDs with arguments for each frontend to translate.
That would make the daemon decide which parts of a request are shown, and that
is a frontend's choice.

Much of what a request shows is user data, which is never translated: item
labels, commit messages, attribute values and process names.

## Decision

**Each frontend translates what it shows itself. The daemon writes the summary
and the description in its own language only.**

- A frontend translates the label of each request `type` and of each choice.
  Both sets are finite (ADR 0016).
- The summary and the description stay in the daemon's language. They are the
  fallback for any kind that a frontend does not render itself.
- A frontend that wants a fully translated view of a kind renders it from the
  request's `data`. It then knows that kind explicitly.
- Desktop notifications are a frontend that runs inside the daemon, so they use
  the locale of the daemon's own process, which is the user's session locale.

## Consequences

- Nothing in the daemon or the API changes for translation. The request types
  and the choices are already the keys that a frontend would translate.
- A partly translated view is possible: translated labels next to a summary and
  a description in the daemon's language.
