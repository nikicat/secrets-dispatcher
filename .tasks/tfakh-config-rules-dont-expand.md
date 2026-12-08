---
status: todo
tags: [web, bug]
---
# The web UI's "Config Rules (28)" section does not expand

## Goal
Clicking the "Config Rules (N)" header in the web UI opens the list of config rules. Today, with the laptop's config (28 rules), the click shows nothing.

Seen 2026-12-08 on v0.7.0-139-gd6015ce, right after the config's rules moved to `operation`/`params` (ADR 0020).

## State
Cause confirmed 2026-12-08: the browser console shows Svelte's `each_key_duplicate`. The section's `{#each configRules as rule, i (rule.name ?? i)}` in web/src/App.svelte (around line 783) is keyed by the rule's name, and the laptop's config has two rules named `symbiosis-kubelogin`.

## Next
Decide whether the config refuses duplicate rule names at load (as it does for remotes, internal/config/config.go) or the list keys by position, and add a test for it.
