---
status: todo
tags: [external-pr, service, gnome, bug]
---
# PAM unlocks the backend keyring at login (PR #35, ADR 0027)

## Goal
At a password login on GNOME, the backend's login keyring stays locked, and
the first secret request asks for the password again.
[#35](https://github.com/nikicat/secrets-dispatcher/pull/35) by timrichardson
found why: `pam_gnome_keyring` sends the password only to
`%t/keyring/control`, where the demoted session daemon listens.

Done when the takeover follows ADR 0027 and two new VM legs pass on noble and
resolute. Then close #35 with thanks, and credit the author with a
`Co-authored-by` trailer.

## Decisions
- ADR 0027 (proposed) replaces the PR's approach:
  - one gnome-keyring, the backend, runs secrets and pkcs11;
  - the session daemon is masked, its socket unit included;
  - a socket unit of the dispatcher's on `%t/keyring/control` and
    `%t/keyring/pkcs11` relays byte for byte to the backend;
  - a socket unit holds the backend's own control socket, so the relay needs
    no retry.
- No linger, and no `WantedBy=default.target` on the backend.
- gnome-keyring's ssh agent (24.04 only) is not carried over.

## State (2026-12-11)
- A spike on noble and resolute, with `systemd-socket-proxyd` as the relay,
  passed every check. Before the backend's socket was held by systemd, it
  lost one login. Report and helpers: the session's job tmp
  (`vm-spike-report.md`, `spike/`); copy what the legs need.
- `e2e/gnome/vm/scenario.sh:147` seeds the keyring with `printf '%s\n'`, so
  its password ends in a newline. Use `printf '%s'`.

## Next
- The dispatcher relays the two sockets, socket-activated, in place of the
  demotion's drop-in (`internal/service/gnomekeyring.go`), with
  `internal/service/backend.go` gaining the backend's socket unit and
  `--components=secrets,pkcs11`. `service uninstall` and `try` restore the
  stock daemon.
- Add `leg_password_login` (gdm password login over QMP; keyring unlocked,
  one gnome-keyring, no dialog) and a leg for the first login after boot with
  linger off. Both fail on today's code.
- Accept ADR 0027 once the legs pass.

## Related
- Tdd5kv (PR #36) was stacked on this PR.
