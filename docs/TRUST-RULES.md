# Trust rules

Trust rules auto-approve (or deny / ignore) known-safe patterns so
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
      request_types: [write]
      process:
        exe: "*chrome*"

    # Auto-approve a deploy script accessing only deploy secrets
    - name: deploy
      action: approve
      process:
        exe: "/usr/bin/ansible-playbook"
      secret:
        collection: "deploy"

  # Auto-approve GPG signing from specific editors/tools
  trusted_signers:
    - exe_path: /usr/bin/nvim
```

Rules match on the client the request came through (`client`), process
attributes (`exe`, `name`, `args`, `cwd`, systemd `unit`) and secret attributes
(`collection`, `label`, custom `attributes`). All patterns are globs
(`path.Match`, **not** regex), and all matchers that are set are AND-ed. `*`
never matches a slash, and `**` matches anything, slashes included. An empty
pattern (`unit: ''`) fails to load: in an `approve` rule it would
otherwise read as unset and silently widen the rule, so omit the key to match
anything.
Process matching checks the **full process chain**, not just the immediate D-Bus
caller — `args` is matched against each individual cmdline argument of each
process in the chain, which is how you identify interpreter-run scripts (whose
`exe` is the interpreter, `/usr/bin/bash`, with the script path only in argv).

### Trusted signers

A `trusted_signers` entry approves git signing requests without a prompt.
`exe_path` names the app that starts the commit, `file_prefix` is a prefix that
every staged file must have, and `repo_path` takes the name of the repository's
top-level directory, not a path. An entry with a `file_prefix` matches only
commits, so annotated tags and push certificates still get a prompt. When git
cannot list the staged files or find the top-level directory, the signing
fails ([ADR 0008](adr/0008-gpg-signing-through-gpg-program.md)). The key keeps the name `repo_path` so existing config files keep working.

### Match on what can't be spoofed

For security-relevant rules — especially `deny` — match on **`exe`**: it compares
the kernel-resolved `/proc/PID/exe` and cannot be forged. **`name`** matches the
process `comm`, which any process can set freely (`prctl(PR_SET_NAME)`) and which
Linux truncates to 15 chars — treat it as advisory only and never rely on it to
block an application. **`args`** is likewise self-reported (a process can rewrite
its argv after exec) — advisory only. **`unit`** matches the caller's real
systemd unit (resolved via `GetUnitByPID`), which is authoritative for
systemd-managed services.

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
downstream named after one fails to load.

```yaml
    - name: symbiosis-gh
      action: approve
      request_types: [get_secret]
      client: symbiosis
      secret:
        collection: default
        attributes:
          service: "gh:github.com"
```

## Matcher reference

| Field | Notes |
|---|---|
| `action` | `approve` · `deny` · `ignore` (`ignore` is valid only for `write`) |
| `request_types` | `get_secret` · `search` · `delete` · `write` · `unlock` · `http_request` — omit to match all, SSH signing included |
| `client` | glob; the client the request came through: `local` for the session bus, the socket's name (without `.sock`) for a forwarded bus — omitted, `deny` matches every client and other actions only `local` |
| `process.exe` | glob; kernel-resolved `/proc/PID/exe` — **preferred** |
| `process.name` | glob; `comm`, 15-char, spoofable — advisory |
| `process.args` | glob; matched per cmdline arg — for interpreter-run scripts |
| `process.cwd` | glob; working directory of any process in the chain |
| `process.unit` | glob; systemd unit name |
| `secret.collection` / `secret.label` | glob; a rule with `secret` matches only `get_secret`, `delete`, `write` and `unlock`, and fails to load if its `request_types` name another or it also sets `search_attributes` or `http` |
| `secret.attributes` | subset match; values are globs. A missing attribute counts as empty |
| `search_attributes` | glob map; a rule with it matches only `search`, and fails to load if its `request_types` name another or it also sets `secret` or `http` |
| `http.method` / `http.host` / `http.path` | glob; a rule with `http` matches only `http_request` (ADR 0014), and fails to load if its `request_types` name another or it also sets `secret` or `search_attributes`. `host` has no port |
