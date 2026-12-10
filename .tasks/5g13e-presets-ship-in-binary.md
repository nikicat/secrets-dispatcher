---
status: todo
tags: [httpproxy, config, refactor]
---
# A config names a shipped preset instead of copying it

## Goal
ADR 0023. `http_apis` entries take `preset: <name>`. The loader merges the
embedded `docs/presets/<name>.yaml` into that API, and the config adds only the
secret, extra operations and lookups, and its rules.

Done when:
- `docs/presets/*.yaml` are embedded, and `preset:` loads one;
- an added operation or lookup that reuses a preset's name fails to load;
- a preset's deny rules come before the config's rules, and its other rules
  after them;
- `config show` prints the merged config;
- REMOTE-PROXY.md's presets section says to name a preset, not paste it;
- the live config's GitHub, Slack and Grafana APIs are cut to `preset:` lines,
  and `config show` matches what they had before.

## Next
Decide where a preset's rules sit in the config's rule list when the config
names several presets: each preset's deny rules first, in the order the
presets are named.
