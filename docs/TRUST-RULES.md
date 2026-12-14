# Rules

A rule decides in advance about the requests whose requester, operation and
parameter values it names
([ADR 0020](adr/0020-requests-are-operations-and-rules-decide-them.md)). Rules
auto-approve (or deny / ignore) known-safe patterns so
secrets-dispatcher only prompts you for the unexpected. After a first pass of
adding rules for the tools you trust, the dispatcher goes quiet — that's the
intended steady state.

Rules live under `serve.rules` in `~/.config/secrets-dispatcher/config.yaml` and
take effect on restart.

## The easy way: the `secrets-rule` agent skill

This repo ships a [Claude Code](https://claude.com/claude-code) skill —
[`.claude/skills/secrets-rule/`](../.claude/skills/secrets-rule/SKILL.md) — that
writes and edits rules for you.

**The intended way is to point it at a specific request.** When something shows
up in the web UI, a desktop notification, or `secrets-dispatcher list` /
`history`, hand its ID prefix to the skill:

> `/secrets-rule b260def`

Because it pulls that exact request from history, the agent has the whole
context — the full process chain, `exe` paths, the secret attributes accessed —
and composes an accurate rule (or adjusts the existing rule that matched) with no
guessing. This is both the easiest and the most reliable path.

You can also just describe what you want in plain language:

> - *"block evolution from reading my secrets"*
> - *"always allow Firefox"*
> - *"ignore Chrome's dummy write probe"*

Either way, the skill:

1. inspects your request history (`secrets-dispatcher history -json`) and the
   journal to pin down the exact process,
2. walks **up** the process chain to the real application (skipping shells,
   terminals, and generic tools like `secret-tool`),
3. composes a rule keyed on the kernel-resolved `exe` (not the spoofable `name`),
4. shows it to you, writes it to `config.yaml`, validates, and offers to restart.

**To use it**, run Claude Code from a clone of this repo, or copy the skill into
your own Claude config once:

```bash
cp -r .claude/skills/secrets-rule ~/.claude/skills/
```

## Writing rules by hand

```yaml
serve:
  rules:
    # Auto-approve Firefox accessing any secret
    - name: firefox
      action: approve
      process:
        exe: "/usr/lib/firefox/firefox"

    # Auto-approve tools running from your project directory
    - name: my-project
      action: approve
      process:
        cwd: "/home/me/src/my-project/*"

    # Auto-approve a shell-script wrapper (exe is the interpreter, so
    # identify the script via its argv)
    - name: logcli-wrapper
      action: approve
      process:
        exe: "/usr/bin/bash"
        args: "/home/me/.local/bin/logcli"

    # Ignore Chrome's dummy secret probe
    - name: chrome-probe
      action: ignore
      operation: secret.write
      process:
        exe: "*chrome*"

    # Auto-approve a deploy script reading only deploy secrets
    - name: deploy
      action: approve
      process:
        exe: "/usr/bin/ansible-playbook"
      operation: secret.read
      params:
        collection: deploy
```

Rules match on the client the request came through (`client`), process
attributes (`exe`, `name`, `args`, `cwd`, systemd `unit`), the operation that
the request performs (`operation`) and the values of its parameters (`params`).
All patterns are globs (`path.Match`, **not** regex), and all matchers that are
set are AND-ed. `operation` and each parameter take a glob, or a list of globs
that a value matches when it matches at least one. `*` never matches a slash, and `**` matches anything, slashes included. An empty
pattern (`unit: ''`) fails to load: in an `approve` rule it would
otherwise read as unset and silently widen the rule, so omit the key to match
anything.

A request performs one operation, with a value for each of its parameters:

| Operation | Request | Parameters |
|---|---|---|
| `secret.read` | an app reads secrets | `item`, `collection`, `label`, `attributes.<key>` |
| `secret.unlock` | an app unlocks items or collections | as `secret.read` |
| `secret.write` | an app creates or changes an item | as `secret.read` |
| `secret.delete` | an app deletes an item or collection | as `secret.read` |
| `secret.search` | an app searches for items | `attributes.<key>`, one per attribute searched for |
| `ssh.sign` | an SSH key signs | `key` (its fingerprint), `host` (empty when unknown) |
| `gpg.sign.commit`, `gpg.sign.tag`, `gpg.sign.push` | git signs a commit, a tag or a push certificate | `repo` |
| `<api>.<operation>` | a proxied HTTP request ([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)) | the path parameters its API declares, and `ref` for a git push |

A request without a parameter that the rule names does not match it. A request
that reads several secrets has one value per secret, as does a push of several
refs: `approve` needs every value to match, `deny` and `ignore` any
([ADR 0005](adr/0005-trust-rules-on-the-process-chain.md)).

Config files written before ADR 0020 use the keys `request_types`, `secret`
and `search_attributes`. They still load, with a warning, as the `operation`
and `params` that they mean. A `trusted_signers` list is ignored, with a
warning. A `gpg.sign.*` rule replaces it. A rule that names exactly `gpg.sign`
loads, with a warning, as `gpg.sign.*`
([ADR 0024](adr/0024-every-operation-writes-its-text-from-templates.md)).

Process matching checks the **full process chain**, not just the immediate D-Bus
caller — `args` is matched against each individual cmdline argument of each
process in the chain, which is how you identify interpreter-run scripts (whose
`exe` is the interpreter, `/usr/bin/bash`, with the script path only in argv).

### Match on what can't be spoofed

For security-relevant rules — especially `deny` — match on **`exe`**: it compares
the kernel-resolved `/proc/PID/exe` and cannot be forged. **`name`** matches the
process `comm`, which any process can set freely (`prctl(PR_SET_NAME)`) and which
Linux truncates to 15 chars — treat it as advisory only and never rely on it to
block an application. **`args`** is likewise self-reported (a process can rewrite
its argv after exec) — advisory only. **`unit`** matches the caller's real
systemd unit (resolved via `GetUnitByPID`), which is authoritative for
systemd-managed services. `repo` in a `gpg.sign.*` rule is the name the signing
client reports, and any process can report any name. Pair it with `exe`
([ADR 0008](adr/0008-gpg-signing-through-gpg-program.md)).

### What an approval says

Each operation writes its approval's action, target and description from Go
templates, as a proxied HTTP operation does
([ADR 0024](adr/0024-every-operation-writes-its-text-from-templates.md)).
`secrets-dispatcher config show --defaults` prints the built-in ones, and
`serve.operations` replaces any of them:

```yaml
serve:
  operations:
    gpg.sign.commit:
      description: "{{.subject}}\nAuthor: {{.author}}\n{{len .staged.files}} files"
```

| Operation | Values |
|---|---|
| `secret.read`, `secret.unlock`, `secret.write`, `secret.delete` | `collection`, and `items`, a record per item with `item`, `collection`, `label` and an `attributes` map |
| `secret.search` | `attributes`, a map |
| `ssh.sign` | `key`, `comment`, `host` |
| `gpg.sign.commit` | `repo`, `subject`, `message`, `author`, `committer`, and `staged` with `files`, `insertions` and `deletions` |
| `gpg.sign.tag` | `repo`, `subject`, `message`, `tag`, `tagger`, `object` |
| `gpg.sign.push` | `repo`, `pushee`, `pusher`, and `ref_updates`, a record per ref with `old`, `new` and `ref` |

A template may call the same functions as an HTTP operation's
([REMOTE-PROXY.md](REMOTE-PROXY.md#calling-https-apis-with-a-credential-the-remote-never-holds)).
`staged` is what the signing client reports from
`git diff --cached`, not part of the signed commit. A template that names a
value its operation lacks, or calls `lookup`, stops the config from loading.
One that fails or renders only whitespace gives way to the built-in one.

### Forwarded buses

A bus forwarded from another machine or container (a `socket` or `sockets`
downstream) reports PIDs from there, so the dispatcher looks none of them up: a
request from it has no process chain or unit, and `process` matchers never
match it. Match it by `client`, the name the forward gives its socket. That
name identifies the tunnel, not a process on the far side, so a client rule
trusts everything that can reach that bus
([ADR 0003](adr/0003-remote-clients-identified-by-their-tunnel.md)). An `approve` or `ignore` rule that
names no `client` covers only the session bus, and a `deny` rule that names
none covers every bus. The names `local`, `ssh-agent` and `unknown` are
reserved. The sockets directory skips a socket named after one, and a `socket`
downstream named after one fails to load. A remote's signing socket files its
requests under client `remote:<name>`, so an `approve` rule for that remote's
signing must name that client
([ADR 0011](adr/0011-remote-signing-through-per-remote-sockets.md)).

```yaml
    - name: symbiosis-gh
      action: approve
      operation: secret.read
      client: symbiosis
      params:
        collection: default
        attributes.service: "gh:github.com"
```

## Matcher reference

| Field | Notes |
|---|---|
| `action` | required: `approve` · `deny` · `ignore` (`ignore` is valid only for `operation: secret.write`); a rule without it fails to load ([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)) |
| `operation` | glob or list of globs on the operation's name; omit to match every operation |
| `params.<name>` | glob or list of globs on the parameter's values; see the table of operations above |
| `client` | glob or list of globs, any of which matches; the client the request came through: `local` for the session bus, the socket's name (without `.sock`) for a forwarded bus, `remote:<name>` for a remote's signing socket ([ADR 0011](adr/0011-remote-signing-through-per-remote-sockets.md)) — omitted, `deny` matches every client and other actions only `local` |
| `process.exe` | glob; kernel-resolved `/proc/PID/exe` of any process in the chain — **preferred** |
| `process.invoker` | glob; kernel-resolved exe of the process that the dispatcher names as the requester. A temporary rule matches on it |
| `process.name` | glob; `comm`, 15-char, spoofable — advisory |
| `process.args` | glob; matched per cmdline arg — for interpreter-run scripts |
| `process.cwd` | glob; working directory of any process in the chain |
| `process.unit` | glob; systemd unit name |
