# Architecture

secrets-dispatcher is a proxy that speaks the freedesktop
[Secret Service](https://specifications.freedesktop.org/secret-service/) protocol
on both sides. It registers as the keyring so applications talk to it unchanged,
and behind it sits your real backend (gnome-keyring, KeePassXC, gopass…). The
same approval pipeline also gates `git commit -S` GPG signing.

## How a request is decided

Every secret access — and every signing request — passes through one decision:
if the caller (matched on its full process chain) hits a rule, it's
auto-approved silently; otherwise you're asked. Either way it's logged.

```mermaid
flowchart LR
    A[Browser]
    B["AI agent<br/>Claude Code · Cursor · Codex"]
    C["CLI / git -S<br/>secret-tool · commit signing"]

    A --> SD
    B --> SD
    C --> SD

    SD["secrets-dispatcher<br/>process chain · rules"]
    SD --> R{"matches a<br/>rule?"}
    R -->|"known, trusted"| AUTO["auto-approve<br/>silently"]
    R -->|"anything else"| ASK["ask you:<br/>approve / deny"]

    AUTO --> KR
    ASK -->|approved| KR
    ASK -->|denied| STOP["blocked"]

    KR[("your keyring / GPG<br/>gnome-keyring · KeePassXC · gopass")]
    SD -.->|"logs every attempt"| LOG[["audit log"]]

    classDef dispatcher fill:#4f46e5,stroke:#3730a3,color:#ffffff;
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#14532d;
    classDef ask fill:#fef9c3,stroke:#ca8a04,color:#713f12;
    classDef stop fill:#fee2e2,stroke:#dc2626,color:#7f1d1d;
    classDef store fill:#e0e7ff,stroke:#6366f1,color:#312e81;
    classDef log fill:#e2e8f0,stroke:#64748b,color:#0f172a;
    class SD dispatcher
    class AUTO ok
    class ASK ask
    class STOP stop
    class KR store
    class LOG log
```

The intent is that after the first-week setup — trust rules for the tools you
trust — the dispatcher goes quiet, prompting only for the unknown.

Rules match the name of the collection that an item is in. A client may
name a collection by an alias, such as `/org/freedesktop/secrets/aliases/default`.
The dispatcher then asks the backend's ReadAlias which collection that is, and
the rules see that collection's name. A call that the rules decide by that name
then goes to the collection's own path, so a client that moves the alias in the
meantime does not change where the call lands. An item has one path under its
collection's name, and a cached approval covers that path. So the dispatcher
refuses an item under an alias path, such as
`/org/freedesktop/secrets/aliases/default/42`, with NoSuchObject. It does so
when a client calls that path, and when it passes the path to a call that the
rules decide, such as GetSecrets or Unlock.

## Process chain detection

When a request arrives, secrets-dispatcher resolves the **full process
ancestry** of the caller, not just the immediate D-Bus sender:

```
Request: GetSecrets → collection/login/github-token
Process chain: claude-code → node → dbus-send
Unit: user@1000.service
```

That's what lets a rule match on the process that actually initiated the
request — distinguishing "Firefox wants my GitHub token" from
"unknown-script → curl → dbus-send wants my GitHub token." Rules match
anywhere in this chain; see [TRUST-RULES.md](TRUST-RULES.md) for the rule syntax
and which identifiers can and can't be spoofed.

## Audit logging

Every request is written to stderr as lines of key=value fields, which
systemd-journald keeps when the dispatcher runs as the user service. The
journal adds its own timestamp:

```
INF request created request_id=73da74fa-… type=get_secret operation=secret.read params="item=/org/freedesktop/secrets/collection/login/12 collection=login label=gh token" action="Read secret" target="gh token" requester="gh[4242] ← fish[4100]"
INF request resolved request_id=73da74fa-… resolution=approved by=web waited=4.2s
INF dbus_call client=local method=GetSecrets result=ok items=[/org/freedesktop/secrets/collection/login/12] request_ids=[73da74fa-…]
```

The Manager writes `request created` and `request resolved` for every request
of every kind, including a request that a rule or the dispatcher settles at
once. `request created` names the operation, its parameters, the action, the
target, the requester and each shown field cut to 100 characters, never the
description.
`by` in `request resolved` names who decided: the surface the user answered on
(`notification`, `web`, `cli`), `rule` with the rule's label in `rule`, what
ended a pending request (`expiry`, `cancelled`, `shutdown`), or what settled a
request at once (`burst`, `disabled`, `no_secret`, ...). The deciders of
[decision.go](../internal/approval/decision.go) list every name. The
transport's `dbus_call` and `http_request` lines list the approval requests that
the call made in `request_ids`.

`serve --log-format json` (or `serve.log_format: json`) writes one JSON object
per line instead.

## Command line and settings

Each command resolves its settings once, at the edge, in three layers: a flag
that the user gives wins over the config file, and the config file wins over
the program's defaults. A setting's zero value means unset in both layers. A
flag left at its zero value does not override the file, and
`Config.WithDefaults` fills every setting that neither layer sets. Because a
zero flag already means unset, the flags merge over the file with `cmp.Or`, and
no kong resolver is needed. A setting whose zero value is a choice, such as
`notifications: false`, is a pointer in `Config`, where nil means unset.
`Config.WithDefaults` returns `Settings`, where every setting is a plain value,
so the code that runs a command never checks for an unset one.

The command line is parsed with [kong](https://github.com/alecthomas/kong). The
settings keep their own types, such as `config.LogLevel`, `config.Path` and
`service.Mode`. Each type decodes a flag and a config-file value through its
`encoding.TextUnmarshaler`.

## Service setup

`service install`, `service uninstall`, `service status` and `try` drive the
user's systemd manager over its D-Bus API, through
[go-systemd](https://github.com/coreos/go-systemd), and do not run `systemctl`.
A dry run still prints each manager call as the `systemctl --user` command that
does the same, and each session bus call as the `busctl --user` command that
does the same, for people to read.

An install is planned as a list of steps. Each step holds a change, as the dry
run prints it, and the call that makes that change. `service install` runs the
list that `service install --dry-run` prints, so the two cannot list different
changes.

`service install` without `--mode` keeps the mode that the config already
serves. A first install, whose config serves nothing yet, gets local. A
reinstall without `--mode` used to reset the mode to local. On a full install,
that dropped the downstream to the dev containers, and every dev container lost
its Secret Service. `service uninstall` leaves the config's serve settings in
place, so a later reinstall still keeps that mode. Switching modes always takes
an explicit `--mode`. On a remote host, for example, `service install --backend`
without `--mode` fails, because a backend applies only to local and full.

The backend unit sets `DBUS_SESSION_BUS_ADDRESS` to the private backend bus only
for a backend that needs the variable to find that bus. gnome-keyring needs it.
A backend given as a command line gets it too, because its program is not known
to take the bus any other way. gopass-secret takes the bus as a flag, so the
variable keeps pointing at the session bus for its children. That matters
because gpg-agent starts pinentry with the `DBUS_SESSION_BUS_ADDRESS` that gpg
passes it, and pinentry must reach the desktop's prompter on the session bus.

On a GNOME desktop with gnome-keyring as the backend, only one gnome-keyring
runs: the backend, with its own control directory,
`$XDG_RUNTIME_DIR/secrets-dispatcher/keyring`
([ADR 0027](adr/0027-the-dispatcher-takes-the-keyring-control-socket.md)).

- The install masks the session's gnome-keyring. Empty unit files mask
  `gnome-keyring-daemon.service` and `gnome-keyring-daemon.socket`, a shadow
  hides its autostart entry, and a D-Bus file masks its activation.
- Two socket units of the dispatcher listen on `$XDG_RUNTIME_DIR/keyring/control`
  and `$XDG_RUNTIME_DIR/keyring/pkcs11`, where `pam_gnome_keyring` and the
  PKCS#11 module connect. A connection starts the dispatcher, so PAM's
  connection at login starts it without linger.
- `serve` takes the two sockets from systemd and relays each connection, byte
  for byte, to the socket of the same name in the backend's directory. So the
  login password reaches the backend and unlocks its login keyring.
- A socket unit of the backend holds the backend's control socket, so a relayed
  connection waits while the backend starts.

With another backend, gnome-keyring is demoted instead
([ADR 0009](adr/0009-gnome-keyring-secrets-only-demotion.md)). An install over
an older takeover removes the demotion. `service uninstall` and `try` remove
the masks and start gnome-keyring's own units again.

## Terms

Each term builds on the ones above it, which it names in italics
([ADR 0020](adr/0020-requests-are-operations-and-rules-decide-them.md)).

- **Requester.** A program that uses something the user guards with the
  dispatcher, such as a secret, a signing key or an API token.
- **Operation.** One kind of use of what the user guards, such as reading a
  secret, signing with an SSH key, or commenting on a GitHub issue.
- **Parameter.** A detail of an _operation_ that changes from one use to the
  next, such as which secret is read, or which issue gets the comment.
- **Request.** One attempt of a _requester_ to perform an _operation_, with a
  value for each of its _parameters_. The dispatcher holds it until it is
  decided.
- **Decision.** What the dispatcher does with a _request_: approve it, so that
  it goes ahead; deny it, so that it fails; or ignore it, so that it is dropped
  without an answer.
- **Rule.** A _decision_ made in advance about every _request_ whose
  _requester_, _operation_ and _parameter_ values it names.
- **Approval.** The user's _decision_ to approve one _request_. It also makes
  a _rule_ that approves the same _operation_ with the same _parameter_ values
  for the same running _requester_ for a few seconds, since programs repeat a
  _request_ in bursts. With it, the user may also make a temporary _rule_ that
  approves them for any run of the same program, for as long as the user
  chooses ([ADR 0004](adr/0004-per-request-approval.md)). Other _rules_ stay in
  `config.yaml` until the user removes them.

## Scope

What the dispatcher protects against depends on where the requester runs.
[SECURITY.md](../SECURITY.md) says what it is in each case, and
[ADR 0026](adr/0026-isolation-is-a-vm-boundary.md) says why.

## Diagram source

The README's architecture diagram is generated from
[`diagram/architecture.html`](diagram/architecture.html); re-render with:

```bash
chromium --headless=new --force-device-scale-factor=2 \
  --screenshot=docs/diagram/architecture.png --window-size=1000,400 \
  docs/diagram/architecture.html
```
