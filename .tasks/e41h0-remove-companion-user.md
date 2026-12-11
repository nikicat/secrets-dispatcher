---
status: todo
tags: [security, refactor]
---
# Remove the companion-user experiment

## Goal
ADR 0026 drops same-OS isolation. Remove what only the companion user needs:
- `internal/companion` and `internal/daemon`;
- the `provision` and `daemon` commands in `main.go`;
- the PAM hook that `provision` installs;
- the companion notes in `CONTRIBUTING.md` and `docs/ARCHITECTURE.md`.

Done when none of them is left and `make check` passes. This also closes
Tp4w8c (the PAM hook's scope), since the hook goes.
