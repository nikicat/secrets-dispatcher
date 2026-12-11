# ADR 0021: a request says who does what to what, and the rest

Date: 2026-12-10 · Status: accepted, amended by
[ADR 0024](0024-every-operation-writes-its-text-from-templates.md)

Amends [ADR 0016](0016-approval-request-model-for-frontends.md) and
[ADR 0019](0019-proxied-requests-are-declared-operations.md).

## Context

A request is shown by the label of its type, a summary and a description
(ADR 0016). Neither says plainly what the request does:

- The label names the kind, not the action. Every proxied call is titled
  "HTTP request", whether it merges a pull request or posts to Slack.
- The summary mixes the action with the thing it changes, as in "Merge PR
  owner/repo#42". For a secret it is only the item's label, and for a gpg
  signature the repository and the commit's subject.
- So no frontend can put the action in a title and what it changes on a line
  of its own. It has to show the summary as it is.

## Decision

**A request is shown as its subject, action, target and description.**

| Part          | What it is                                                                                                                                                                                      |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `subject`     | Who asks: the requester (ADR 0016), meaning a process chain or a remote client. The daemon takes it from the sender. No payload or template writes it.                                          |
| `action`      | What the request does, such as "Merge PR", "Sign commit" or "Read secret". One line of plain text, at most 40 characters.                                                                       |
| `target`      | The full name of what it acts on, which stands on its own: `owner/repo#42`, `#channel`, a secret's label, a key. One line of plain text, at most 80 characters. It may be empty.                |
| `description` | Everything else that decides the answer: the merge method, a comment's body, a commit's message, the collection. At most 5 lines, each at most 100 characters. A line may read "Author: Alice". |

- **The subject comes only from the sender.** A payload cannot forge who asks,
  or leave it out.
- **The target is a full name, not a part that the description completes.** The
  user reads `owner/repo#42` without the description, and a frontend can show the
  subject and the target on one line.
- **The action replaces the label of the type wherever a request is shown.**
  The type stays in the model for rules and for custom handling. A frontend no
  longer needs a table of labels.
- **An operation writes its action, target and description as templates** over its
  parameters and its `show` fields, as it wrote its summary and description
  (ADR 0019). Without a template, or when its template renders only
  whitespace or fails, a default takes its place, so an approval always shows
  some text. The failure is logged. The defaults are:
  - the action is the operation's full name, `<api>.<operation>`;
  - the target is built from its path parameters;
  - the description holds a line per `show` field.
- **The daemon writes all three in its own language** (ADR 0017), as it wrote
  the summary.

Each request type fills them as follows:

| Request            | Action                           | Target            | Description                                           |
| ------------------ | -------------------------------- | ----------------- | ----------------------------------------------------- |
| get_secret, unlock | Read secret, Unlock              | the item's label  | collection, attributes, other items                   |
| write, delete      | Write secret, Delete secret      | the item's label  | collection, attributes                                |
| search             | Search secrets                   | the attributes    | "every item" when none are named                      |
| ssh_sign           | SSH sign                         | the key's comment | fingerprint, host                                     |
| gpg_sign           | Sign commit, Sign tag, Sign push | the repository    | message, author, files (ADR 0024: subject, diff stat) |
| HTTP operation     | its template, such as Merge PR   | `owner/repo#42`   | its `show` fields                                     |

## Consequences

- The summary goes, and the description no longer holds the target. The
  API's JSON, the request log, the notification, the web card and the CLI
  change shape, and the operations' `summary` templates become `action` and
  `target` in the presets and in configs.
- A notification is titled by its action. Its first line is the subject and
  the target (ADR 0024: `target @ subject`).
- A GraphQL mutation names what it acts on only by a node id. Slack and
  Grafana requests name it by a channel id or a uid. An API declares lookups
  that its templates call to turn such an id into a name:
  - A lookup is sent upstream with the API's own secret before a rule or the
    user decides, since the approval needs the name to show.
  - Argument values go only into whole path segments, query values or GraphQL
    variables, so a client cannot turn a lookup into another request.
  - A lookup runs exactly one of the API's operations, checked at load, so it
    reads only what the API already allows.
  - A lookup that fails shows its arguments, so the approval shows the id. It
    fails on an error, after 2 seconds, on a non-2xx answer or when its format
    fails. It never fails the request, since a lookup only changes what the
    approval says.
  - Rules never match on the target, so a lookup changes only text, never a
    decision.
  - Answers are kept for 10 minutes and shared by every remote. A lookup sends
    the API's secret, not the remote's, so its answer is the same for each.
