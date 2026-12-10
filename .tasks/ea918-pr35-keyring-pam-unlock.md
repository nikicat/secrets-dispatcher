---
status: todo
tags: [external-pr, service, gnome, bug]
---
# PAM unlocks the backend keyring at login (port of PR #35)

## Goal
Decide on [#35](https://github.com/nikicat/secrets-dispatcher/pull/35) by
timrichardson, a bug fix. At every GNOME login the user gets an "Authentication
required" dialog for the login keyring:
- `pam_gnome_keyring` only delivers the password to a daemon on the standard
  `$XDG_RUNTIME_DIR/keyring/control` socket.
- The backend unit used `--control-directory=%t/secrets-dispatcher/keyring`, so
  PAM unlocked its own daemon instead. The dispatcher's takeover then killed
  that daemon.

The fix moves the backend to `%t/keyring`, adds `WantedBy=default.target` so
the backend runs from boot under linger, and enables it on install.

## S## State (2026-12-10)
- Not fixed on `master`: the backend still uses the private control dir
  (`internal/service/backend.go:105`), the demoted daemon sits on `%t/keyring`
  (`gnomekeyring.go:64`), and the backend unit has no `[Install]`.
- The PR's own commits are 46a3bf8 (backend on `%t/keyring`, `WantedBy`,
  enable on install) and 93b52ca (demoted daemon on `%t/keyring-session`).
  Every file conflicts with `master` (typed systemd commands, `RuntimeDir`,
  kong). None of the 18 stacked commits under them may come along.
- CI fails for reasons of the stack: `fast` on the #33 commit (prompt bound to
  its sender), the VM jobs because `e2e/gnome/vm/scenario.sh:245` still looks
  for the old control paths.

## Next
Port the two commits onto `master` with the author's credit
(`Co-authored-by`), or ask the author to resubmit them alone. Before it lands:
- Handle Ubuntu's `gnome-keyring-daemon.socket`, which also listens on
  `%t/keyring/control`; the demotion must stop or mask it, or the backend and
  socket activation race for the path.
- Update `scenario.sh` and run the VM gate.
- Amend ADR 0009, which says PAM unlocks the session daemon.
- Decide on linger. Without it the backend can still start after the PAM
  session on the first login after boot. With it the unlocked backend outlives
  logout; record that trade-off in the ADR.

elated
- Tdd5kv (PR #36) is stacked on this PR.
- Tp4w8c: the companion's own PAM hook.
