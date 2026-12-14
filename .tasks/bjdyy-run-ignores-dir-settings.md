---
status: todo
tags: [refactor, run, unparsed-input]
---
# run ignores the configured state directory

## Goal
`run.go:27` and `run.go:124`: `run` finds its directories with
`config.LookupRuntimeDir` and `config.LookupStateDir`, and reads neither the
config file nor the flags. So it keeps client secrets in the default state
directory even when `state_dir` or `--state-dir` names another, where every
other state-dir reader uses `cfg.StateDir.OrDefault()` (`main.go:515`,
`main.go:787`, `gpgsign/run.go:153`). The runtime directory has no setting
today, and the daemon looks it up the same way (`main.go:672`), so `run` finds
the daemon's profile namespace; a setting added later would split them the same
way. ARCHITECTURE.md "Command line and settings" says each command resolves its
settings at the edge. Done when `run` takes both directories from the settings
the daemon uses.
Found by unsmell run 20261214-020517 (b2-2).

## Next
Decide (a CLI change):
- Option A (recommended): `runCmd` embeds `settingsFlags`, loads the config,
  and reads the state directory as `cfg.StateDir.OrDefault()`; the runtime
  directory is resolved in the same place, beside it. `docs/REMOTE-PROXY.md:310`
  says "the state directory" instead of the `$XDG_STATE_HOME` path.
- Option B: keep the fixed default paths, and say in `run`'s help and in
  REMOTE-PROXY.md that `run` does not read the config file.
