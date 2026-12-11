package service

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/keyringrelay"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

// The private Secret Service that a local or full install runs behind the
// dispatcher (ADR 0001): one of BackendKeywords or a command line.
type Backend struct{ backendKind }

type backendKind interface {
	// Returns the command that secrets-dispatcher-backend.service runs.
	// Errors when a keyword's program is not installed.
	exec() (systemd.Command, error)
	// Returns the backend's unit files, whose service runs cmd. The service
	// sets only the variables the backend needs (docs/ARCHITECTURE.md, Service
	// setup).
	units(cmd systemd.Command) unitFiles
	// Returns what a takeover from provider does to the session's own
	// gnome-keyring.
	sessionKeyring(provider Provider) sessionKeyring
	String() string
}

// Returns the backend's unit files, whose service runs its own command.
// Errors when a keyword's program is not installed.
func (b Backend) unitFiles() (unitFiles, error) {
	cmd, err := b.exec()
	if err != nil {
		return nil, err
	}
	return b.units(cmd), nil
}

// gopass-secret as the backend, which takes the private bus as a flag.
type gopassBackend struct{}

func (gopassBackend) exec() (systemd.Command, error) {
	// gopass-secret ignores DBUS_SESSION_BUS_ADDRESS and crash-loops without
	// --bus-address.
	path, err := findProgram("gopass-secret")
	if err != nil {
		return nil, err
	}
	return systemd.NewCommand(path, "service", "--bus-address", backendBus.Address()), nil
}

func (gopassBackend) String() string { return "gopass" }

// The service keeps the session bus in its environment for the program's
// children (docs/ARCHITECTURE.md, Service setup).
func (gopassBackend) units(cmd systemd.Command) unitFiles {
	return unitFiles{backendServiceUnit: backendServiceFile(cmd, nil)}
}

func (gopassBackend) sessionKeyring(provider Provider) sessionKeyring {
	return keyringBehindOtherBackend(provider)
}

var _ backendKind = gopassBackend{}

// gnome-keyring as the backend: the one gnome-keyring that runs (ADR 0027).
type gnomeKeyringBackend struct{}

func (gnomeKeyringBackend) exec() (systemd.Command, error) {
	// The dispatcher relays the session's control directory to this one
	// (ADR 0027).
	return gkDaemonCommand("secrets,pkcs11", backendControlDir)
}

func (gnomeKeyringBackend) String() string { return "gnome-keyring" }

// systemd holds the control socket, so a relayed connection waits while the
// backend starts (ADR 0027).
func (gnomeKeyringBackend) units(cmd systemd.Command) unitFiles {
	return unitFiles{
		backendSocketUnit:  {content: fmt.Sprintf(backendSocketTemplate, keyringrelay.Control.In(backendControlDir))},
		backendServiceUnit: backendServiceFile(cmd, backendBusEnv, backendSocketUnit),
	}
}

func (gnomeKeyringBackend) sessionKeyring(Provider) sessionKeyring { return keyringRelayed{} }

var _ backendKind = gnomeKeyringBackend{}

// Mirrors gnome-keyring's own gnome-keyring-daemon.socket.
const backendSocketTemplate = `[Unit]
Description=Secrets Dispatcher - control socket of the gnome-keyring backend

[Socket]
Priority=6
Backlog=5
ListenStream=%s
DirectoryMode=0700
Service=` + string(backendServiceUnit) + `

[Install]
WantedBy=sockets.target
`

// A backend given as a command line, run verbatim.
type backendCommand string

func (c backendCommand) exec() (systemd.Command, error) { return systemd.RawCommand(string(c)), nil }

func (c backendCommand) String() string { return string(c) }

// A command line's program is not known to take the private bus as a flag, so
// it gets the bus in its environment (docs/ARCHITECTURE.md, Service setup).
func (backendCommand) units(cmd systemd.Command) unitFiles {
	return unitFiles{backendServiceUnit: backendServiceFile(cmd, backendBusEnv)}
}

func (backendCommand) sessionKeyring(provider Provider) sessionKeyring {
	return keyringBehindOtherBackend(provider)
}

var _ backendKind = backendCommand("")

// Returns what a backend other than gnome-keyring does to the session's
// gnome-keyring. It demotes gnome-keyring when gnome-keyring is the provider
// (ADR 0009).
func keyringBehindOtherBackend(provider Provider) sessionKeyring {
	if provider.is(ProviderGnomeKeyring) {
		return keyringDemoted{}
	}
	return keyringUntouched{}
}

// The private bus that the backend serves on.
var backendBus = config.SystemdRuntimeDir.BackendBusSocket()

// Hands a backend the private bus through its environment.
var backendBusEnv = []string{"DBUS_SESSION_BUS_ADDRESS=" + backendBus.Address()}

// The gnome-keyring backend's private control directory.
var backendControlDir = config.SystemdRuntimeDir.KeyringControlDir()

var (
	BackendGopass       = Backend{gopassBackend{}}
	BackendGnomeKeyring = Backend{gnomeKeyringBackend{}}
)

var backendKeywords = []Backend{BackendGopass, BackendGnomeKeyring}

// Returns the keywords that Backend.UnmarshalText accepts, as
// config.Alternatives lists them.
func BackendKeywords() string {
	names := make([]string, len(backendKeywords))
	for i, k := range backendKeywords {
		names[i] = k.String()
	}
	return config.Alternatives(names)
}

// Parses a backend keyword, or a command line when text contains a slash.
// Errors when text is neither.
func (b *Backend) UnmarshalText(text []byte) error {
	s := string(text)
	if strings.Contains(s, "/") {
		*b = Backend{backendCommand(s)}
		return nil
	}
	i := slices.IndexFunc(backendKeywords, func(k Backend) bool { return k.String() == s })
	if i < 0 {
		return fmt.Errorf("backend must be %s, or a command line that contains a slash, got %q", BackendKeywords(), s)
	}
	*b = backendKeywords[i]
	return nil
}
