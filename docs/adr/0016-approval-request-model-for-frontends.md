# ADR 0016: frontends show a request through a common model, and read its data only for custom handling

Date: 2026-12-04 · Status: accepted

## Context

A request reaches the user through several frontends
([ADR 0007](0007-approval-surfaces.md)): desktop notifications, browser
notifications, the CLI and the web UI. They can show very different amounts. A
browser notification shows one plain-text title and a short body that the OS may
cut. A CLI table gives a request one cell of 25 characters. The web UI can show
anything.

Each frontend has worked out for itself how to describe each kind of request
([ADR 0015](0015-request-envelope-and-payload.md)), and the copies drift. The
desktop notification titles a gpg sign request "Sign commit", and the browser
notification titles it "Commit Signing Request". The browser notification labels
every write, delete, unlock and ssh_sign request "Type: search".

There are two ways to stop the drift, and both fail. If the frontends are dumb,
the daemon must know what each frontend can display, so that it can format a
request for it. If the frontends are smart, every frontend must know every kind
and its fields. Named fields with display hints, such as a label and a value
marked "path" or "monospace", fail too. Frontends start to key off the field
names, and the hints mix what a value means with how it is drawn.

## Decision

**Every request offers the same model, which a frontend can show without knowing
anything about its kind. The structured data stays available for a frontend that
wants to handle a kind itself.**

(Amended 2026-12-10: [ADR 0021](0021-a-request-is-subject-action-target-description.md)
replaces `summary` and `description` with `action`, `target` and `description`,
and the action replaces the label of the type.)

| Field         | What it is                                                                                                                                                                                                                                                                                |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `type`        | The kind of request, one of a finite, defined set: `get_secret`, `unlock`, `write`, `delete`, `search`, `ssh_sign` and `gpg_sign`. Trust rules name the same set.                                                                                                                         |
| `requester`   | Who asks, as a sum type. It is a local process on the session bus (its process chain, PID and unit), a local process that asks the SSH agent, or a remote host, which is named by its tunnel ([ADR 0003](0003-remote-clients-identified-by-their-tunnel.md)). Every variant has a `name`. |
| `summary`     | One line of plain text, at most 80 characters, that names the request's object, and its action when the type's label does not say it. A frontend shows it beside the type's label. Lists and notifications show it.                                                                       |
| `description` | At most 5 lines of plain text, at most 100 characters each, with the facts that the summary lacks and that decide whether to approve, deny, or open the details. It may be empty.                                                                                                         |
| `data`        | The structured data of the request, which holds it in full. Its format depends on `type`.                                                                                                                                                                                                 |
| `choices`     | The answers the user can give: approve, deny, and `add_rule`, an approval that also adds a temporary rule, when the request allows one ([ADR 0004](0004-per-request-approval.md)). The `add_rule` choice carries the rule that it adds.                                                   |

- **Facts that do not change the decision stay in `data`.** (Amended
  2026-12-09: the description described the request in full, so a notification
  could not show it.) Such facts are a D-Bus path, a key id or a commit's
  parent. For an HTTP operation's own summary and description, see
  [ADR 0019](0019-proxied-requests-are-declared-operations.md).
- **The summary and the description are plain text with no formatting.** A
  frontend adds its own emphasis to its own layout, such as a bold first line.
  It decides how much of the text to show, and it escapes the text for its
  medium, as ADR 0007 requires for notification markup.
- **The summary and the description are written in the daemon's language.** The
  daemon never learns a frontend's locale. See
  [ADR 0017](0017-i18n-in-the-frontends.md) for how translation could work.
- **The only per-kind knowledge every frontend needs is the label of each
  `type`.** The set is finite, so this is a table, not rendering code. A
  frontend that meets a type it does not know shows the summary and the
  description, and in a full view it shows `data` as text, as the CLI's `show`
  does.
- **A frontend shows what it does not know.** A requester type or a choice that
  a newer daemon sends keeps its name or its id, so a frontend shows it instead
  of failing.
- **A history entry names who or what decided it in `by`, apart from its
  `resolution`.** (Amended 2026-12-09: approval by a rule was the resolution
  `auto_approved`.) `by` is an object tagged by `kind`: `user` with the
  `surface` the user answered through, `rule` with the rule's label, `settled`
  with the `name` of what settled the request at once, and `ended` with the
  `name` of what ended a pending request without the user. Every `by` also
  carries a `label`, the text a frontend shows for it, so a frontend shows a
  decider it does not know.
- **Custom handling is optional.** A frontend may read `data` for the kinds it
  knows, for example to lay out a commit or to prefill a trust rule.

## Consequences

- A new kind, such as the HTTP proxy's
  ([ADR 0014](0014-http-credential-proxy.md)), needs its data, its summary, its
  description and a label for its `type`. Every frontend can then show it.
- The daemon writes the summary and the description once, in Go, so the
  frontends' copies of that logic go.
- The API's JSON changes. Today a request carries its `payload`, the sender as
  `sender_info` beside the client name, and a separate `auto_approve_scope`.
  They become `data`, a `requester` sum type and `choices`, and `summary` and
  `description` are added.
