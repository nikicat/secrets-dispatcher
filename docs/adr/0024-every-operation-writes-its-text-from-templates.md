# ADR 0024: every operation writes its text from templates

Date: 2026-12-11 · Status: accepted

Amends [ADR 0008](0008-gpg-signing-through-gpg-program.md),
[ADR 0020](0020-requests-are-operations-and-rules-decide-them.md),
[ADR 0021](0021-a-request-is-subject-action-target-description.md) and
[ADR 0023](0023-presets-ship-in-the-binary.md).

## Context

ADR 0020 made every request an operation, and ADR 0021 gave every request an
action, a target and a description. But only an HTTP operation writes them from
templates (ADR 0019). The dispatcher's own operations, `secret.*`, `ssh.sign`
and `gpg.sign`, write them in Go, and `gpg.sign` writes three kinds of text,
for a commit, a tag and a push. To show a commit's diff stat instead of its
author and files, someone had to change the code, although only the text
changed. A user cannot change that text at all.

## Decision

**The dispatcher's own operations write their action, target and description
from templates, as an HTTP operation does.**

- **The templates are the same.** They use the same Go text/template syntax,
  functions and `missingkey=error` as an HTTP operation's (ADR 0021). Each
  operation documents the values that its templates read. For example,
  `gpg.sign.commit` reads `.repo`, `.subject`, `.message`, `.author`,
  `.committer` and `.staged`, and `secret.read` reads `.collection` and
  `.items`.
- **A value keeps its type, and the template writes every word.** A list stays
  a list, a count a number and attributes a map, so no text is formatted
  before the template sees it. A template may call `plural` besides the
  builtins.
- **`gpg.sign` splits into `gpg.sign.commit`, `gpg.sign.tag` and
  `gpg.sign.push`.** Each signs one kind of object and has its own values, so no
  template branches on the kind. A rule that names `gpg.sign` exactly is read as
  `gpg.sign.*`, with a warning at load that names the rule, so existing configs
  keep their meaning. Nothing else accepts the old name.
- **The default templates ship in the binary** as a preset of the
  dispatcher's own operations, like the API presets (ADR 0023). Their output is
  what the Go code wrote before, except for a commit's description (below). The
  Go code that writes the text goes.
- **A config may replace an operation's templates.** It names the operation
  under `serve.operations`, with an `action`, a `target` or a `description`, and
  each template it sets replaces the default's. It cannot add an operation or
  change its parameters, since the dispatcher, not the config, decides what a
  request is.
- **A template reads only values that the request holds.** A value that the
  client reports, rather than one read from the signed object, is documented
  as the client's. For example, `.staged` of `gpg.sign.commit` comes from the
  client's `git diff --cached`, not from the commit (ADR 0008). The client's
  copy of a value that the signed bytes hold is never offered, so a template
  cannot show a forged author.
- **Shared fragments are named once.** The built-in templates call named
  templates, such as `item` (an item's label, or its path when it has none) and
  `attributes`, so every secret operation shows an item the same way and a
  change to that is made in one place. A config's template may call them too.
- **A failed template falls back.** A config's template that renders only
  whitespace or fails is replaced by the default's. An action that is still
  blank is replaced by the operation's name, so an approval always has an
  action. The failure is logged.
- **There are no lookups.** A built-in operation has no upstream API to ask.
- **A commit's default description is its subject and its diff stat**, such as
  `3 files changed, 61 insertions(+), 46 deletions(-)`, as git diff --shortstat
  writes it. The author, the committer and the file list stay in the request's
  data, for a frontend that shows them.
- **A notification's first line reads `target @ subject`**, such as
  `owner/repo#42 @ gh`, for every operation. It is a layout of the frontend, not
  a template.

## Consequences

- The text of every request, built-in or HTTP, is written in one way and
  changed in one place: a template.
- The client sends the staged change's line counts (`--numstat`), since no
  template can show a value that the request does not hold.
- `config show --defaults` prints the built-in templates, so a user can copy
  one before changing it. It does not yet print the shared fragments.
- The text stays in the daemon's language (ADR 0017). A frontend that
  translates a request renders it from the request's data, not from this text.
- A rule, a history entry or a log line now names the kind of object signed.
