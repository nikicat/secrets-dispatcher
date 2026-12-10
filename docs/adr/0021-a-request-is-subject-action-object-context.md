# ADR 0021: a request says who does what to what, and the rest

Date: 2026-12-10 · Status: proposed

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

**A request is shown as its subject, action, object and context.**

| Part      | What it is                                                                                                                                                                           |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `subject` | Who asks: the requester (ADR 0016), meaning a process chain or a remote client. The daemon takes it from the sender. No payload or template writes it.                               |
| `action`  | What the request does, such as "Merge PR", "Sign commit" or "Read secret". One line of plain text, at most 40 characters.                                                            |
| `object`  | The full name of what it acts on, which stands on its own: `owner/repo#42`, `#channel`, a secret's label, a key. One line of plain text, at most 80 characters. It may be empty.     |
| `context` | Every other fact that decides the answer: the merge method, a comment's body, a commit's message, the collection. At most 5 lines of at most 100 characters, as the description was. |

- **The subject comes only from the sender.** A payload cannot forge who asks,
  or leave it out.
- **The object is a full name, not a part that the context completes.** The
  user reads `owner/repo#42` without the context, and a frontend can show the
  subject and the object on one line.
- **The action replaces the label of the type wherever a request is shown.**
  The type stays in the model for rules and for custom handling. A frontend no
  longer needs a table of labels.
- **An operation writes its action, object and context as templates** over its
  parameters and its `show` fields, as it writes its summary and description
  today (ADR 0019). Without a template:
  - the action is the operation's name;
  - the object is built from its path parameters;
  - the context holds its `show` fields.
- **The daemon writes all three in its own language** (ADR 0017), as it writes
  the summary today.

Each request type fills them as follows:

| Request            | Action                           | Object            | Context                             |
| ------------------ | -------------------------------- | ----------------- | ----------------------------------- |
| get_secret, unlock | Read secret, Unlock              | the item's label  | collection, attributes, other items |
| write, delete      | Write secret, Delete secret      | the item's label  | collection, attributes              |
| search             | Search secrets                   | the attributes    | "every item" when none are named    |
| ssh_sign           | SSH sign                         | the key's comment | fingerprint, host                   |
| gpg_sign           | Sign commit, Sign tag, Sign push | the repository    | message, author, files              |
| HTTP operation     | its template, such as Merge PR   | `owner/repo#42`   | its `show` fields                   |

## Consequences

- The summary and the description go. The API's JSON, the request log, the
  notification, the web card and the CLI change shape, and the operations'
  `summary` and `description` templates become `action`, `object` and
  `context` in the presets and in configs.
- A notification is titled by its action. Its first line is the subject and
  the object.
- A GraphQL mutation names what it acts on only by a node id. Its object needs
  a lookup before the approval (task T7crx0), or it shows the id.
