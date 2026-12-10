---
status: todo
tags: [external-pr, proxy, gnome, bug]
---
# Pin a keyring prompt to the prompter that began it (port of PR #36)

## Goal
Decide on [#36](https://github.com/nikicat/secrets-dispatcher/pull/36) by
timrichardson, a bug fix. During login, `org.gnome.keyring.SystemPrompter`
can change owner in the middle of a prompt: a D-Bus-activated gcr-prompter
takes the name from the shell. The backend's `StopPrompting` then reaches a
prompter that never saw the `BeginPrompting`. The unlock dialog is left
orphaned over a dimmed desktop.

The fix makes three changes:
- `BeginPrompting` resolves the prompter's unique bus name, and the rest of the
  conversation stays pinned to it.
- Forwarded calls carry `FlagNoAutoStart`.
- If the pinned prompter vanishes, the bridge sends `PromptDone` itself.

It comes with two new Go tests.

## State (2026-12-10)
- Not fixed on `master`: `internal/proxy/prompter.go:84-95` forwards every
  call through `toShell` by the well-known name, with no `NoAutoStart` and no
  owner watch.
- The PR's own commit is 70006a7 (`forward.go`, `prompter.go`,
  `prompter_test.go`). All three files conflict with `master`.
- It re-implements helpers `master` has: `busDaemon.nameOwner`
  (`internal/proxy/busdaemon.go:47`) and the `NameOwnerChanged` tracker
  (`internal/proxy/tracker.go`).

## Next
Port 70006a7 onto `master` with the author's credit, reusing those helpers,
and fix its defects first:
- Pin the owner before `BeginPrompting` is sent. The PR stores it only after
  the call returns, so a `PromptReady` that arrives first still goes out by the
  well-known name.
- Watch the pinned unique name, not the well-known one. If gcr-prompter has
  taken the name and the shell then dies, the PR never sends `PromptDone`.
- Match `NameOwnerChanged` with an `arg0` filter instead of taking every name
  change on the bus.
- Keep the two tests and add one for `PromptReady` before the pin.
- Check it against ADR 0001.
