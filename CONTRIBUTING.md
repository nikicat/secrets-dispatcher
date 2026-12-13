# Contributing

Contributions are welcome! Here's how to get started.

## Building

**Prerequisites:** Go 1.27+, Node (the version CI uses, pinned in `.nvmrc`), [pnpm](https://pnpm.io/installation), Make.
The pnpm version is pinned in `web/package.json` (`packageManager`), and pnpm switches to it on its own.

```bash
git clone https://github.com/nikicat/secrets-dispatcher.git
cd secrets-dispatcher
make build        # Full build (frontend + Go binary)
make backend-dev  # Quick Go build (uses dev frontend proxy)
```

## Testing

```bash
make test-go      # Go unit/integration tests
make test-e2e     # Playwright E2E tests (chromium)
make test-e2e-all # E2E tests in all browsers
make pre-commit   # Lint + format + tests (run before submitting)
prek install      # Once per clone: lint the changed files before each commit
```

## Development Workflow

1. `make backend-dev` — builds Go binary to `.build/`
2. `make dev` — starts Vite dev server with API proxy to `:8484`
3. Run `.build/secrets-dispatcher serve` for the backend

The frontend (Svelte) live-reloads. The Go binary needs rebuilding on backend changes.

## Demos

```bash
make demo   # record the install/try screencasts in the Tier-2 GNOME VM → .build/demos/
```

`make demo` boots the same Ubuntu desktop VM the e2e suite uses and
screen-records the install/try arc typed into a real GNOME terminal (see
`e2e/gnome/vm/demo.sh`). Videos are build artifacts, never committed; the manual
[Demos workflow](.github/workflows/demos.yml) records them in CI and publishes
them to the `secrets-dispatcher-ci-media` sidecar repo (the README screencasts
come from there).

## Code Style

- **Go:** `gofmt` (enforced by CI). Run `make fmt-go` to auto-format.
- **Frontend:** Prettier (with `prettier-plugin-svelte`) + ESLint (with
  `typescript-eslint` and `eslint-plugin-svelte`), enforced by CI. Run
  `make fmt-frontend`.
- **Static analysis:** `go vet`, `staticcheck` and the analyzers in `gopls`
  (enforced by CI).
- **Formatting-only commits** are listed in `.git-blame-ignore-revs`, so that
  `git blame` shows who last changed a line's code, not its layout. GitHub
  reads the file on its own. For local blame, run this once per clone:
  `git config blame.ignoreRevsFile .git-blame-ignore-revs`.

## Submitting Changes

1. Fork the repository
2. Create a feature branch from `master`
3. Make your changes
4. Run `make pre-commit` and ensure it passes
5. Open a pull request with a clear description of what and why

## Project Structure

```
.
├── main.go                 # CLI entrypoint (kong parser)
├── internal/
│   ├── api/                # HTTP API + embedded frontend + WebSocket
│   ├── apiclient/          # Client for the daemon's HTTP API
│   ├── approval/           # Approval engine + rules
│   ├── certdir/            # A CA directory, as openssl rehash writes it, that tools read through SSL_CERT_DIR (ADR 0022)
│   ├── cli/                # CLI commands (list, approve, deny, login, ...)
│   ├── config/             # Configuration loading
│   ├── dbus/               # D-Bus types of the Secret Service API
│   ├── delaygroup/         # Delayed callbacks, one per key, cancellable
│   ├── dhcrypto/           # Diffie-Hellman session encryption (Secret Service)
│   ├── expiring/           # Map and set whose keys expire
│   ├── gpgsign/            # GPG signing proxy
│   ├── httpproxy/          # HTTP proxy that attaches credentials after approval (ADR 0014)
│   ├── keyringrelay/       # Relays gnome-keyring's session sockets to the backend (ADR 0027)
│   ├── logging/            # Structured audit logging
│   ├── netns/              # Network namespaces that local profiles' tools join (ADR 0022)
│   ├── notification/       # Desktop notifications
│   ├── poll/               # Wait for a condition; retry with backoff
│   ├── procutil/           # Process chain detection
│   ├── proxy/              # Secret Service proxy on D-Bus
│   ├── randhex/            # Random IDs and secrets as hex text
│   ├── secretservice/      # The daemon's own Secret Service client
│   ├── sender/             # The process behind a request, as API and CLI see it
│   ├── service/            # systemd service management + keyring takeover
│   ├── sshagent/           # SSH agent proxy — gates key signing through approval
│   ├── strs/               # Helpers for string types and items keyed by them
│   ├── systemd/            # Unit names, unit files, drop-ins and ExecStart lines
│   ├── testutil/           # Test helpers
│   ├── textfile/           # Small text files the setup code writes into home
│   ├── texttmpl/           # Go text templates checked against their inputs
│   └── unixsock/           # The daemon's unix sockets: paths, listening, dialing, peer credentials
├── cmd/mock-secret-service/ # Test fixture Secret Service backend
├── web/                    # Svelte frontend (pnpm + Vite)
├── e2e/                    # Playwright + Tier-2 GNOME VM end-to-end suite
├── packaging/              # AUR PKGBUILD and packaging assets
├── scripts/                # Build / release / CI helper scripts
└── docs/                   # Documentation
```

