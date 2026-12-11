# ADR 0008: Gate git signing at `gpg.program`; the daemon runs gpg

Date: 2026-02-24 · Status: accepted, amended by
[ADR 0024](0024-every-operation-writes-its-text-from-templates.md)

## Context

`git commit -S` hands gpg whatever bytes it is given, and gpg-agent signs them
with no human-visible context, so an agent or CI step can produce a commit
signed as the user that the user never reviewed. gpg-agent's own prompt is
pinentry, which shows the key, not the commit.

## Decision

- `secrets-dispatcher gpg-sign setup` writes a wrapper script that runs
  `secrets-dispatcher gpg-sign`, a thin client, and points git's `gpg.program`
  at it. git runs `gpg.program` as one executable path and does not split it
  into words, so the setup writes a script, not the command line itself.
- For a signing call, the thin client parses the payload (commit, annotated tag
  or push certificate), collects context from the repository it runs in (repo
  name via `git rev-parse --show-toplevel`, staged files via
  `git diff --cached --name-only`), and submits it to the daemon over the local
  API socket with the master token ([ADR 0006](0006-api-auth-cookie-and-login-token.md)).
  (Amended 2026-12-11 by ADR 0024: the client runs
  `git diff --cached --numstat --no-renames -z`, and its line counts feed the
  default commit description.)
- The daemon has the request decided, by a rule or by the user, then **runs
  gpg itself** (`--status-fd=2 -bsau <key>`) and returns the signature, the
  status lines and the exit status, which the thin client passes back to git.
- The repository name and the staged files describe the working tree, not the
  bytes being signed, so the daemon cannot check them, and any process that
  speaks the socket protocol could forge them. The prompt therefore shows the
  author, committer and message that the daemon reads from the bytes it signs,
  not the ones the client reported. (Amended 2026-12-11 by ADR 0024: the
  default description shows the subject and the diff stat. The author and the
  committer stay in the request's data.)
- Config rules decide `gpg.sign` as they decide every operation
  ([ADR 0020](0020-requests-are-operations-and-rules-decide-them.md)). No
  allow-list of its own skips the prompt. (Amended 2026-12-10: a
  `trusted_signers` list approved signing without a prompt when a listed app
  was in the requester's chain. It was removed, because any process that the
  app starts, or that starts or replaces the app, could get the user's key to
  sign without asking. So could any process that reports a trusted
  repository's name, since the client reports that name. A `gpg.sign` rule is
  the user's explicit choice, written as every other rule is. Since `repo` is
  reported by the client, a rule that must hold against forgery matches on
  `exe` or `invoker`, not on `repo`.)
- Only a commit carries the staged files. They describe the tree of the commit
  being made, so for a tag or a push certificate they would mislead the
  prompt.
- When git cannot name the repository or list a commit's staged files, the
  signing fails, so the prompt never shows facts that git did not report.
- Only those three kinds are signed. Bytes that are none of them are refused,
  because the prompt could not show what they are.
- Calls that are not signing (verification, `--list-keys`, …) pass straight
  through to the real gpg.
- `commit.gpgsign true` is recommended, so a plain `git commit` is gated too.
  The setup leaves that setting to the user.

## Consequences

- The approval shows the repository, message and changed files, not a hash.
- Only git's signing goes through the dispatcher: a process that runs `gpg` or
  talks to gpg-agent directly is not gated ([ADR 0002](0002-visibility-not-isolation.md)).
- The thin client needs the API socket and token, so it works only where the
  daemon runs; remote signing needs [ADR 0011](0011-remote-signing-through-per-remote-sockets.md).
- git runs the thin client without the dispatcher's flags, so it finds the
  token through the default config file. A daemon started with another state
  directory or config file is not found.
