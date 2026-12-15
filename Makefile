MAKEFLAGS += -j

.PHONY: all build install deps-frontend frontend embed-frontend backend backend-dev backend-go notifstub notifprobe pushstub clean test test-go test-e2e test-e2e-all test-e2e-browser \
	test-e2e-gnome test-e2e-gnome-container test-e2e-gnome-vm demo playwright-install dev version release pre-commit screenshots \
	check check-embed check-go check-go-fmt check-go-vet check-go-staticcheck check-go-gopls check-sqlc check-frontend check-frontend-fmt check-frontend-lint \
	check-python check-python-lint check-python-fmt check-python-types check-python-test fmt fmt-go fmt-frontend fmt-python

all: build

# pnpm in the frontend project; scripts run with cwd web/
PNPM := pnpm --dir web

# The build tag that skips the embed of the frontend dist
GO_TAGS := dev

# The copy of web/dist that the Go binary embeds
EMBED_DIST := internal/api/web/dist

# Install frontend dependencies exactly as locked. pnpm leaves .modules.yaml
# alone when nothing changed, so touch it to keep the stamp newer than its
# prerequisites.
web/node_modules/.modules.yaml: web/package.json web/pnpm-lock.yaml
	$(PNPM) install --frozen-lockfile
	touch $@

deps-frontend: web/node_modules/.modules.yaml

# Build the frontend
frontend: deps-frontend
	$(PNPM) build

# Copy frontend dist to internal/api for embedding. The dist is committed
# (go-install support), so the copy must be exact: remove first, or stale
# content-hashed bundles from previous builds accumulate and the freshness
# check (CI) can never pass.
embed-frontend: frontend
	mkdir -p $(dir $(EMBED_DIST))
	rm -rf $(EMBED_DIST)
	cp -r web/dist $(EMBED_DIST)

# Fails when a fresh build of web/ differs from the index. The rebuilt files
# stay in place to be committed.
check-embed: embed-frontend
	@if ! git diff --quiet -- $(EMBED_DIST) || [ -n "$$(git ls-files --others --exclude-standard -- $(EMBED_DIST))" ]; then \
		git status --short -- $(EMBED_DIST); \
		echo "$(EMBED_DIST) is stale. Commit the rebuilt files above."; \
		exit 1; \
	fi

# Version from git (fallback for untagged repos)
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "v0.0.0-g$$(git rev-parse --short HEAD)")

# Extra flags passed to the Go linker (e.g. "-linkmode=external -s -w")
GO_LDFLAGS ?=

# Build the Go binary (includes embedded frontend)
backend: embed-frontend
	go build -ldflags "-X main.version=$(VERSION) $(GO_LDFLAGS)" -o secrets-dispatcher .

# Build Go binary without embedded frontend (for dev/testing)
# Outputs to .build/ to avoid overwriting ./secrets-dispatcher used by local service
backend-dev: frontend
	@mkdir -p .build
	go build -tags $(GO_TAGS) -ldflags "-X main.version=$(VERSION)" -o .build/secrets-dispatcher .

# Full build
build: backend

# Install destination. Override PREFIX (e.g. PREFIX=/usr) or set DESTDIR for
# staged/packaging installs.
PREFIX ?= $(HOME)/.local

# Install the built ./secrets-dispatcher binary to $(PREFIX)/bin
# (default: ~/.local/bin). Run `make build` first.
install:
	install -Dm755 secrets-dispatcher $(DESTDIR)$(PREFIX)/bin/secrets-dispatcher

# Run frontend dev server (with API proxy to localhost:8484)
dev: deps-frontend
	$(PNPM) dev

# Run all tests
test: test-go test-e2e

# Go tests only
test-go:
	go test -tags $(GO_TAGS) -race ./...

# E2E tests (no embed needed — proxy serves frontend from web/dist)
test-e2e: backend-dev pushstub
	$(PNPM) test:e2e

# E2E tests in all browsers (chromium + firefox)
test-e2e-all: backend-dev pushstub
	ALL_BROWSERS=1 $(PNPM) test:e2e

# E2E tests for a single browser (usage: make test-e2e-browser PLAYWRIGHT_BROWSER=firefox)
# not BROWSER: that is the environment's URL opener, which VS Code and others set
PLAYWRIGHT_BROWSER ?= chromium
test-e2e-browser: backend-dev pushstub
	ALL_BROWSERS=1 $(PNPM) test:e2e --project=$(PLAYWRIGHT_BROWSER)

# Go-only dev binary (no frontend, no Node). Distinct output so it can't race
# a parallel backend-dev build of .build/secrets-dispatcher.
backend-go:
	@mkdir -p .build
	CGO_ENABLED=0 go build -tags $(GO_TAGS) -ldflags "-X main.version=$(VERSION)" -o .build/secrets-dispatcher-go .

# The push service that the Web Push e2e test points Firefox at (task Tr1t4w).
pushstub:
	@mkdir -p .build
	CGO_ENABLED=0 go build -o .build/pushstub ./e2e/pushstub

# Notification e2e helpers (ADR 0007): notifstub captures Notify args (Tier-1), notifprobe
# asserts no expired-close against real gnome-shell (Tier-2, pushed into the VM).
notifstub:
	@mkdir -p .build
	CGO_ENABLED=0 go build -o .build/notifstub ./e2e/gnome/notifstub

notifprobe:
	@mkdir -p .build
	CGO_ENABLED=0 go build -o .build/notifprobe ./e2e/gnome/notifprobe

# Tier-1 GNOME e2e: real gnome-keyring behind the proxy on private buses.
# Needs gnome-keyring + libsecret installed (Ubuntu/CI); elsewhere use
# test-e2e-gnome-container.
test-e2e-gnome: backend-go notifstub
	timeout 120 e2e/gnome/fast.sh .build/secrets-dispatcher-go .build/notifstub

# Same, inside an ubuntu:24.04 container (podman or docker)
test-e2e-gnome-container: backend-go notifstub
	e2e/gnome/container.sh .build/secrets-dispatcher-go .build/notifstub

# Tier-2 GNOME e2e: real Ubuntu desktop VM (qemu+KVM+cloud-init), covers the
# takeover/re-grab/reversal acceptance gates. First run provisions a cached
# desktop base image (~10 min); each run boots a throwaway overlay.
# UBUNTU_SERIES picks the release (noble = 24.04 LTS, resolute = 26.04 LTS):
#   make test-e2e-gnome-vm UBUNTU_SERIES=resolute
UBUNTU_SERIES ?= noble
export UBUNTU_SERIES
test-e2e-gnome-vm: backend-go notifprobe
	e2e/gnome/vm/run.sh provision
	e2e/gnome/vm/run.sh destroy
	e2e/gnome/vm/run.sh boot
	e2e/gnome/vm/run.sh wait-desktop
	NOTIFPROBE=.build/notifprobe e2e/gnome/vm/scenario.sh .build/secrets-dispatcher-go
	e2e/gnome/vm/run.sh destroy

# Screen-recorded product demos from the Tier-2 GNOME VM (same cached desktop
# base as test-e2e-gnome-vm). Output: .build/demos/*.mp4 + *.webp (locally the
# hardware path records mp4 directly; CI's software path records webm then
# transcodes) — throwaway artifacts, never committed; demos.yml uploads them from
# CI. GO_REF picks what the on-camera `go install` fetches.
#
# VNC_DISP (target-scoped, not on the e2e path): boots the VM with a VNC display
# so record.sh can capture the framebuffer host-side — the only way to record
# continuously across the demo_install relogin. Needs gstreamer on the host
# (rfbsrc); demos.yml installs it. Set VM_GL=1 locally (GPU) for animations.
# RECORD_HW=1 (target-scoped): use the host GPU's VA-API H.264 encoder so the
# capture keeps up at 30 fps; record.sh falls back to software VP8 if unavailable.
demo: export VNC_DISP := 41
demo: export RECORD_HW := 1
demo: backend-go
	e2e/gnome/vm/run.sh provision
	e2e/gnome/vm/run.sh destroy
	e2e/gnome/vm/run.sh boot
	e2e/gnome/vm/run.sh wait-desktop
	e2e/gnome/vm/demo.sh .build/demos .build/secrets-dispatcher-go
	e2e/gnome/vm/run.sh destroy

# Install Playwright browser with system deps (usage: make playwright-install PLAYWRIGHT_BROWSER=chromium)
# CI's runner gets the browsers' libraries from --with-deps, which needs root; the dev container's
# image has them already
PLAYWRIGHT_DEPS := $(if $(CI),--with-deps)
playwright-install: deps-frontend
	$(PNPM) exec playwright install $(PLAYWRIGHT_DEPS) $(PLAYWRIGHT_BROWSER)

# Generate screenshots for docs (output: docs/screenshots/)
screenshots: backend-dev
	SCREENSHOTS=1 $(PNPM) test:e2e --project=chromium tests/screenshots.spec.ts

# Show the version that will be embedded
version:
	@echo $(VERSION)

# Cut a new release and block until the Release workflow succeeds (binary
# uploads + AUR publish). See scripts/release.sh for details and guards.
# Usage:
#   make release BUMP=patch|minor|major   # bump the latest vX.Y.Z tag
#   make release TAG=v1.2.3               # explicit tag
release:
	@BUMP="$(BUMP)" TAG="$(TAG)" scripts/release.sh

# Clean build artifacts. internal/api/web/dist is COMMITTED (go-install
# support) — never remove it here; `make embed-frontend` refreshes it.
clean:
	rm -rf web/dist secrets-dispatcher .build

# Run checks and tests in parallel
pre-commit: check test

# --- Checks (linters, formatters, static analysis) ---

# Run all checks
check: check-go check-sqlc check-frontend check-python

# The files that the checks cover, as paths from the repo root
tracked_files = $(wildcard $(shell git ls-files -co --exclude-standard '$(1)'))
GO_FILES ?= $(call tracked_files,*.go)
WEB_FILES ?= web/.
PY_FILES ?= $(call tracked_files,*.py)

GO_PKGS = $(sort $(patsubst %/,./%,$(dir $(GO_FILES))))

# Fails when a package's sqlc-generated queries differ from its SQL.
SQLC_DIRS = $(patsubst %/,%,$(dir $(call tracked_files,*sqlc.yaml)))
check-sqlc:
	@for d in $(SQLC_DIRS); do (cd $$d && go tool sqlc diff) || { echo "$$d: run go generate ./$$d"; exit 1; }; done

# All Go checks
check-go: $(if $(GO_FILES),check-go-fmt check-go-vet check-go-staticcheck check-go-gopls)

# Go formatting check (fails if any files need formatting)
check-go-fmt:
	@unformatted=$$(gofmt -l $(GO_FILES)); \
	if [ -n "$$unformatted" ]; then \
		echo "Go files need formatting:"; \
		echo "$$unformatted"; \
		echo "Run 'make fmt-go' to fix."; \
		exit 1; \
	fi

# Go vet
check-go-vet:
	go vet -tags $(GO_TAGS) $(GO_PKGS)

# Go staticcheck
check-go-staticcheck:
	go tool staticcheck -tags $(GO_TAGS) $(GO_PKGS)

# Runs gopls's own analyzers (writestring and others), which vet and staticcheck
# lack, hints included. Skips generated files. Fails when gopls prints a finding
# or exits nonzero.
check-go-gopls:
	@out=$$(GOFLAGS=-tags=$(GO_TAGS) go tool gopls check -severity=hint $$(grep -L '^// Code generated .* DO NOT EDIT\.$$' $(GO_FILES))) && [ -z "$$out" ] || { echo "$$out"; exit 1; }

# All frontend checks (types + formatting + lint)
check-frontend: check-frontend-fmt check-frontend-lint deps-frontend
	$(PNPM) check

# Frontend formatting check
check-frontend-fmt: deps-frontend
	$(PNPM) exec prettier --check --ignore-unknown $(patsubst web/%,%,$(WEB_FILES))

# Frontend linting
check-frontend-lint: deps-frontend
	$(PNPM) exec eslint --no-warn-ignored $(patsubst web/%,%,$(WEB_FILES))

# The Python tools, pinned with the scripts' dependencies in pyproject.toml
PY_RUN = uv run --locked
RUFF = $(PY_RUN) ruff
MYPY = $(PY_RUN) mypy

# All Python checks
check-python: $(if $(PY_FILES),check-python-lint check-python-fmt check-python-types check-python-test)

check-python-lint:
	$(RUFF) check $(PY_FILES)

check-python-fmt:
	$(RUFF) format --check $(PY_FILES)

check-python-types:
	$(MYPY) --strict $(PY_FILES)

# The scripts' own checks
check-python-test:
	PYTHONPATH=scripts $(PY_RUN) python -m unittest discover --start-directory scripts/presets/tests --top-level-directory scripts

# --- Auto-formatters ---

# Format all code
fmt: fmt-go fmt-frontend fmt-python

# Format Go code
fmt-go:
	gofmt -w .

# Format frontend code
fmt-frontend: deps-frontend
	$(PNPM) fmt

# Format and fix Python code
fmt-python:
	$(RUFF) check --fix $(PY_FILES)
	$(RUFF) format $(PY_FILES)
