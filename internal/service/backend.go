package service

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

// The private Secret Service that a local or full install runs behind the
// dispatcher (ADR 0001): one of BackendKeywords or a command line.
type Backend struct{ backendKind }

// The sealed variants of Backend: *backendKeyword, gnomeKeyringBackend and
// backendCommand.
type backendKind interface {
	// Returns the command that secrets-dispatcher-backend.service runs.
	// Errors when a keyword's program is not installed.
	exec() (systemd.Command, error)
	// Returns the backend's unit files, given the command that its service
	// runs. The service sets only the variables the backend needs
	// (docs/ARCHITECTURE.md, Service setup).
	units(cmd systemd.Command) unitFiles
	// Returns what a takeover from provider does to the session's own
	// gnome-keyring.
	sessionKeyring(provider Provider) sessionKeyring
	String() string
}

// A backend named by a keyword, whose program takes the private bus as a flag
// and is looked up at install time.
type backendKeyword struct {
	name    string
	program func() (systemd.Command, error)
}

func (k *backendKeyword) exec() (systemd.Command, error) { return k.program() }
func (k *backendKeyword) String() string                 { return k.name }

// The service keeps the session bus in its environment for the program's
// children (docs/ARCHITECTURE.md, Service setup).
func (*backendKeyword) units(cmd systemd.Command) unitFiles { return plainBackendUnits(cmd, nil) }

func (*backendKeyword) sessionKeyring(provider Provider) sessionKeyring {
	return keyringBehindOtherBackend(provider)
}

var _ backendKind = (*backendKeyword)(nil)

// gnome-keyring as the backend: the one gnome-keyring that runs (ADR 0027).
type gnomeKeyringBackend struct{}

func (gnomeKeyringBackend) exec() (systemd.Command, error) { return gnomeKeyringExec() }
func (gnomeKeyringBackend) String() string                 { return "gnome-keyring" }

// systemd holds the control socket, so a relayed connection waits while the
// backend starts (ADR 0027).
func (gnomeKeyringBackend) units(cmd systemd.Command) unitFiles {
	return unitFiles{
		backendSocketUnit: {content: fmt.Sprintf(backendSocketTemplate, backendControlDir.Path(keyringControlSocket))},
		backendServiceUnit: {
			content: backendServiceContent(cmd, backendBusEnv, busSocketUnit, backendSocketUnit),
			note:    "private backend: " + cmd.ExecLine(),
		},
	}
}

func (gnomeKeyringBackend) sessionKeyring(Provider) sessionKeyring { return keyringRelayed{} }

var _ backendKind = gnomeKeyringBackend{}

// A backend given as a command line, run verbatim.
type backendCommand string

func (c backendCommand) exec() (systemd.Command, error) { return systemd.RawCommand(string(c)), nil }

func (c backendCommand) String() string { return string(c) }

// A command line's program is not known to take the private bus as a flag, so
// it gets the bus in its environment (docs/ARCHITECTURE.md, Service setup).
func (backendCommand) units(cmd systemd.Command) unitFiles {
	return plainBackendUnits(cmd, backendBusEnv)
}

func (backendCommand) sessionKeyring(provider Provider) sessionKeyring {
	return keyringBehindOtherBackend(provider)
}

var _ backendKind = backendCommand("")

// Returns the unit file of a backend that needs only the private bus.
func plainBackendUnits(cmd systemd.Command, env []string) unitFiles {
	return unitFiles{backendServiceUnit: {
		content: backendServiceContent(cmd, env, busSocketUnit),
		note:    "private backend: " + cmd.ExecLine(),
	}}
}

// Returns what a backend other than gnome-keyring does to the session's
// gnome-keyring: demotes it when it is the provider (ADR 0009).
func keyringBehindOtherBackend(provider Provider) sessionKeyring {
	if provider.is(ProviderGnomeKeyring) {
		return keyringDemoted{}
	}
	return keyringUntouched{}
}

// The private bus that the backend serves on, with %t for systemd to expand.
var backendBus = config.SystemdRuntimeDir.BackendBusSocket()

// Hands a backend the private bus through its environment.
var backendBusEnv = []string{"DBUS_SESSION_BUS_ADDRESS=" + backendBus.Address()}

// The gnome-keyring backend's private control directory, with %t for systemd
// to expand.
var backendControlDir = config.SystemdRuntimeDir.KeyringControlDir()

var (
	BackendGopass       = Backend{&backendKeyword{name: "gopass", program: gopassExec}}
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

func gopassExec() (systemd.Command, error) {
	// gopass-secret ignores DBUS_SESSION_BUS_ADDRESS and crash-loops without
	// --bus-address.
	path, err := findProgram("gopass-secret")
	if err != nil {
		return nil, err
	}
	return systemd.NewCommand(path, "service", "--bus-address", backendBus.Address()), nil
}

func gnomeKeyringExec() (systemd.Command, error) {
	path, err := findProgram("gnome-keyring-daemon")
	if err != nil {
		return nil, err
	}
	return systemd.NewCommand(path, "--foreground", "--components=secrets,pkcs11",
		// The dispatcher relays the session's control directory to this one
		// (ADR 0027).
		"--control-directory="+backendControlDir.String()), nil
}
