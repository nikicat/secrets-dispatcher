# ADR 0028: a rewrite in Rust

Date: 2026-12-11 · Status: proposed

## Context

The dispatcher is about 20,600 lines of Go and 17,000 lines of Go tests, in 27
packages, with a Svelte web UI of about 3,700 lines. The largest packages are
approval (3,400), httpproxy (2,700), proxy (2,400), service (2,200), api (1,600)
and config (1,400).

The code is written in a style that Go supports only by convention:

- **Sum types.** A value that is one of several kinds is a sealed interface
  with a method on each variant, never a kind field and a switch. Go does not
  check that a switch over such an interface covers every variant, and a new
  variant that someone forgets compiles.
- **No impossible states.** Go has nil pointers, nil maps and zero values that
  every type must accept, so a field that is "set only when …" stays possible.
- **Parsed input.** Every config type that is a sum or a newtype needs its own
  `UnmarshalYAML` (eight today), written by hand.

Since [ADR 0026](0026-isolation-is-a-vm-boundary.md), the security of the
remote setup rests on two parts of the dispatcher: who a channel is, and how
rules decide a request
([ADR 0020](0020-requests-are-operations-and-rules-decide-them.md)). The
dispatcher also holds secrets in memory, and Go's garbage collector copies and
keeps memory that the code cannot reliably wipe.

## What Rust would give

- **Sum types the compiler checks.** An `enum` with data in each variant, and a
  `match` that fails to compile when it misses one. Requests, decisions, rule
  matchers, by-whom records and topologies would all be enums.
- **No nil, no zero values.** `Option` and `Result` say where a value may be
  missing or a call may fail, and a struct has no value until every field is set.
- **Parsing by derive.** `serde` derives decoding for tagged enums and newtypes,
  so the hand-written `UnmarshalYAML` methods go away.
- **Data races are compile errors**, not something the race detector may catch
  in a test.
- **Secrets can be wiped.** The `zeroize` and `secrecy` crates clear a secret
  when it is dropped and keep it out of debug output.
- **Parts of the core can be proved.** Rule matching and the decision are pure
  functions. A model checker, Kani, can prove properties of them for bounded
  inputs, such as "a deny rule always wins", "a revoked session never
  answers a request" ([ADR 0025](0025-the-web-ui-logs-in-browsers-on-other-hosts.md)) or "a
  temporary rule never outlives its expiry". Verus and Creusot can prove more,
  with more effort; both are research tools. Nothing comparable exists for Go.
  The proofs cover only the core: D-Bus, HTTP and the files stay tested, not
  proved.

## What it would cost

**Libraries.** Every Go dependency has a Rust counterpart:

| Go | Rust | Note |
|--|--|--|
| godbus | zbus | async; serves objects and forwards raw messages |
| go-systemd (D-Bus API, socket activation) | zbus-systemd, listenfd, sd-notify | |
| x/crypto, the Secret Service DH session | RustCrypto (hkdf, aes, cbc, sha2), or oo7's session code | |
| coder/websocket, net/http | axum, tokio-tungstenite | |
| elazarl/goproxy (TLS-terminating proxy) | hudsucker, rcgen | younger, fewer users |
| gqlparser | apollo-parser or graphql-parser | |
| kong | clap | |
| yaml.v3 | serde with serde_norway or serde-saphyr | `serde_yaml` is no longer maintained |
| fsnotify | notify | |
| tint, slog | tracing | |
| text/template, templatecheck | minijinja | another syntax; see below |
| the SSH agent proxy | ssh-agent-lib, ssh-key | |

**Harder in Rust:**

- **Config templates change syntax.** Operation text is a Go `text/template`
  that users may override in their config
  ([ADR 0024](0024-every-operation-writes-its-text-from-templates.md)), checked
  against its inputs by templatecheck. minijinja can check as much at load: it
  compiles a template, lists the variables it uses so that they can be checked
  against the operation's parameters, and fails on an undefined value in strict
  mode. `config validate` would also render each template once with sample
  values. The shared fragments become macros. What changes is the syntax
  (`{{.label}}` becomes `{{ label }}`, `{{with .x}}` becomes `{% if x %}`), so
  users' overrides need rewriting; the built-in templates ship in the binary
  ([ADR 0023](0023-presets-ship-in-the-binary.md)). A converter for these
  simple templates is mechanical. A port of Go's syntax, gtmpl, is partial and
  unmaintained.
- **Async everywhere.** The proxy, the HTTP server and the D-Bus bridge become
  tokio tasks. Cancellation and lifetimes across `await` take more care than
  goroutines and contexts.
- **The TLS-terminating proxy** rests on a smaller library than goproxy.
- **Build time and contributors.** Builds are slower, and outside contributors
  so far have written Go.

**The rewrite itself.** All 37,000 lines are rewritten, and the 17,000 lines
of unit tests with them. New features wait meanwhile, such as the HTTPS
listener of ADR 0025. Three things carry over unchanged and check that the
rewrite does what the Go code did:
- the web UI;
- its Playwright tests, which drive the real HTTP API;
- the GNOME VM tests, which drive the real D-Bus and systemd
  ([ADR 0010](0010-e2e-on-a-real-desktop-vm.md)).

**One more option it opens.** oo7, a Rust Secret Service library, reads and
writes gnome-keyring's file format, and its authors are writing a keyring
daemon. A Rust dispatcher could one day hold the keyring itself, with no
gnome-keyring behind it
([ADR 0027](0027-the-dispatcher-takes-the-keyring-control-socket.md)). That
daemon is still in development.

## Options

1. **Rewrite all of it in Rust**, in one piece, with the Playwright and VM
   tests as the check that nothing changed, and a converter for users'
   template overrides.
2. **Rewrite the core first.** Rules, decisions and the request model move to a
   Rust library with proofs. Go calls it through cgo, or it runs as its own
   process. That adds a boundary in the place where the code is most
   intertwined.
3. **Stay in Go, and add checkers.** go-check-sumtype checks that a switch over
   a sealed interface covers every variant, exhaustive does the same for enums,
   and nilaway finds nil dereferences. Core properties are tested with
   property-based tests (rapid), not proved. This gives part of the benefit at
   almost no cost, and it does not wipe secrets.

## Decision

Not decided. Option 3 can be done now whatever is chosen. The choice between
1 and the rest waits for ADR 0025 and ADR 0027 to land.
