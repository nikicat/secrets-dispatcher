# ADR 0023: presets ship in the binary, and a config names them

Date: 2026-12-11 · Status: accepted, amended by
[ADR 0024](0024-every-operation-writes-its-text-from-templates.md)

Amends [ADR 0014](0014-http-credential-proxy.md) and
[ADR 0019](0019-proxied-requests-are-declared-operations.md).

## Context

An API is written out in full in the config: its hosts, routes, operations,
lookups and rules (ADR 0014, ADR 0019). The GitHub, Slack and Grafana presets in
`docs/presets/` are meant to be pasted in. So a config holds hundreds of lines
that the project maintains, beside the few that are the user's own. A fix to a
preset reaches a config only when someone copies it over by hand, and a config
that was edited cannot be told apart from one that is only out of date.

## Decision

**The presets are embedded in the binary, and a config names one instead of
copying it.**

```yaml
http_apis:
  - preset: github
```

- **A preset gives the API's name, hosts, routes, secret item, operations,
  lookups and rules.** The config gives what is the user's: the host when the
  preset's is a placeholder, the secret item when it differs from the preset's,
  and its own rules. An entry's hosts, routes and secret replace the preset's.
  It may not rename the API, since the preset's rules match its name.
- **A config may add to a preset's API.** Operations and lookups it declares
  are added to the preset's. A name that the preset already uses is an error
  when the config is resolved, so a preset's operation is never silently
  replaced. A config removes an operation by denying it with a rule.
- **A preset's deny rules come before the config's rules, and its other rules
  after them.** The first rule that matches decides (ADR 0020). So a preset's
  floor, such as denying the endpoints that mint tokens, holds whatever the
  config approves, and a config's own rule beats a preset's approval.
- **`config show --defaults` prints the merged config**, so the whole API can still be read
  in one place.
- **An API with no `preset` is written out in full, as before.**

## Consequences

- An upgrade brings a preset's new operations, actions, targets and lookups to
  every config that names it.
- An upgrade can also change what a request needs to be approved, for example
  when an operation moves into a preset's read rule. The changelog names each
  preset change.
- The presets in `docs/presets/` become the embedded files, and stay valid
  configs on their own, so the guide can still show them whole.
- Generating a preset's operations from published specs (Tvmmvn) writes the
  embedded file, and no config needs editing.
