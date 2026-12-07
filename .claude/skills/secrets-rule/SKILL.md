---
name: secrets-rule
description: Create, modify, or manage secrets-dispatcher rules. TRIGGER when the user wants to "block", "deny", "allow", "approve", or "ignore" an application or process from accessing secrets, mentions suspicious or unwanted Secret Service requests, asks to add/edit/remove rules in secrets-dispatcher config, or says "add rule" / "trust rule". DO NOT TRIGGER for secrets-dispatcher Go source code development, config schema changes, or general coding tasks.
argument-hint: "<description or request-id-prefix>"
---

# secrets-dispatcher Trust Rule Management

Create or modify rules based on the user's request. The user may provide:
- A free-text description: "block evolution from accessing secrets"
- A request ID prefix from history: "b260def"
- A vague concern: "something is accessing my keyring"

## Step 1: Understand the Request

Parse `$ARGUMENTS` (or the user's message if auto-triggered). Determine:
- **Intent**: block (deny), allow (approve), ignore, or investigate?
- **Target**: which application/process?
- **Scope**: all request types, or specific ones (search, get_secret, write, delete, unlock)?

If the intent is unclear, ask ONE focused question using AskUserQuestion. Don't ask about things you can resolve from history/logs.

## Step 2: Gather Evidence

Run these in parallel to identify the exact process details:

**In-memory history** (most useful — has full process chain with exe paths):
```
secrets-dispatcher history -json
```

If a request ID prefix was given, filter to it:
```
secrets-dispatcher history -json | jq '.[] | select(.request.id | startswith("PREFIX"))'
```

Otherwise, search for entries matching the user's description — look at process names, exe paths, searched attributes, unit names.

**Journald logs for the current session** (shows request flow, denials, errors):
```
journalctl --user -u secrets-dispatcher.service --since today --no-pager | tail -200
```

From the evidence, extract:
- `request.requester.process_chain[].exe` — **full executable path** (preferred for rules)
- `request.requester.process_chain[].name` — comm name (CAUTION: truncated to 15 chars by Linux)
- `request.requester.systemd_unit` — systemd unit if applicable
- `request.requester.type` — `process`, `ssh_agent`, or `remote` (then `request.requester.name` is the client name)
- `request.type` — what request types the process makes
- `request.data.attributes` — search patterns used (search requests)
- `request.data.objects[].attributes` — secret attributes accessed (`request.data.object` for write and delete)

## Step 3: Present Findings

Show the user a brief summary of what you found:
- The process exe path and chain
- What request types it made and how often
- What secrets/attributes it accessed
- Any existing rules that already match or partially overlap

## Step 4: Compose the Rule

Build a rule. When choosing process identifiers, walk UP the process chain to find the **application** that initiated the request. Skip:
- Shells: fish, bash, zsh, sh
- Terminals: terminator, alacritty, kitty, gnome-terminal, konsole
- Sandboxes: firejail, bwrap, flatpak
- Generic D-Bus/secret CLI tools: secret-tool, dbus-send, busctl

**Prefer `process.exe`** with the full path from history. Avoid `process.name` unless the exe is unavailable (name is truncated at 15 chars by `/proc/PID/comm`).

**Interpreter-run scripts** (shebang wrappers): the kernel reports the interpreter as exe (`/usr/bin/bash`), and the script path only appears in argv. Anchor these with `exe` (the interpreter) + `args` (the script's full path from `process_chain[].args`).

Do NOT include in the rule:
- `process.name` when exe is available (redundant, and name may be truncated)
- `secret.label` (usually too specific / session-dependent)
- Attributes that are clearly session-specific with no useful pattern

Show the proposed rule as YAML and ask the user to confirm or adjust before writing.

## Step 5: Write the Rule

1. Read `~/.config/secrets-dispatcher/config.yaml`
2. Add the rule under `serve.rules`, before `trusted_signers:`
3. Maintain existing YAML formatting (8-space indentation for rules)

## Step 6: Validate

```
secrets-dispatcher config show
```

Check output for errors. If validation fails, fix the YAML and retry.

## Step 7: Offer Restart

After writing, ask the user:

> Rule written. Restart secrets-dispatcher to apply?
> ```
> systemctl --user restart secrets-dispatcher.service
> ```

Only run the restart if the user confirms.

## Config Format Reference

Valid actions: `approve`, `deny`, `ignore` (ignore only valid for `operation: secret.write`)
Operations and their params (docs/TRUST-RULES.md):
- `secret.read`, `secret.unlock`, `secret.write`, `secret.delete` — params `item`, `collection`, `label`, `attributes.<key>`
- `secret.search` — params `attributes.<key>`, one per attribute searched for
- `ssh.sign` — params `key` (fingerprint), `host`; `gpg.sign` — param `repo`
- `<api>.<operation>` for proxied HTTP requests — the API's path params, `ref` for a git push

A history entry's request `type` maps to an operation: `get_secret` → `secret.read`, `unlock` → `secret.unlock`, `write` → `secret.write`, `delete` → `secret.delete`, `search` → `secret.search`, `ssh_sign` → `ssh.sign`, `gpg_sign` → `gpg.sign`, `http_request` → its `data.operation`.
Matchers use `path.Match` glob syntax (NOT regex). All matchers that are set are AND-ed. `operation` and each param take a glob, or a list of globs that a value matches when it matches at least one. A request without a param the rule names does not match. An empty pattern fails to load; omit the key to match anything. The old keys `request_types`, `secret` and `search_attributes` still load with a warning — never write them.

```yaml
serve:
    rules:
        - name: rule-name           # descriptive kebab-case
          action: approve            # approve | deny | ignore
          operation: secret.read     # glob or list; omit to match ALL operations
          process:
              exe: /usr/bin/app      # glob, matches any process in chain
              name: app              # glob, matches any process in chain (15-char limit!)
              args: /path/to/script  # glob, matches any single cmdline arg of any process in chain — use for interpreter-run scripts (exe would be /usr/bin/bash)
              cwd: /home/user/proj   # glob, matches any process in chain
              unit: "app-*"          # glob, matches systemd unit name
          params:                    # optional; each a glob or list of globs
              collection: default
              label: "GitHub*"
              attributes.service: kubelogin
              attributes.username: "kubelogin/tokencache/*"
```
