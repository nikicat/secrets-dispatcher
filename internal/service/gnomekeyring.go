package service

import (
	"context"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/keyringrelay"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
	"github.com/nikicat/secrets-dispatcher/internal/textfile"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

const (
	gkServiceUnit systemd.Unit = "gnome-keyring-daemon.service"
	gkSocketUnit  systemd.Unit = "gnome-keyring-daemon.socket"
)

const (
	gkDropInName    = "50-secrets-dispatcher.conf"
	gkAutostartName = "gnome-keyring-secrets.desktop"
)

// The session's own gnome-keyring control directory, where pam_gnome_keyring
// connects.
var sessionKeyringDir = config.SystemdRuntimeRoot.Sub("keyring")

var gkManagedComment = "# Managed by secrets-dispatcher; removed by " + UninstallCommand.hint() + ".\n"

var gkDropInTemplate = gkManagedComment +
	`# Demotes gnome-keyring to non-secrets components so secrets-dispatcher can
# own org.freedesktop.secrets while pkcs11 and PAM unlock keep working.
[Service]
ExecStart=
ExecStart=%s
`

var gkAutostartShadow = gkManagedComment +
	`# Hides the stock /etc/xdg/autostart gnome-keyring secrets kicker, which
# would otherwise respawn a secrets daemon into a fresh session.
[Desktop Entry]
Type=Application
Name=Secret Storage Service
Hidden=true
`

// Returns the drop-in that demotes gnome-keyring, in dir.
func gkDropIn(dir systemd.UnitDir) managedDropIn {
	return managedDropIn{narratedFile[systemd.DropIn]{
		file:    dir.DropIn(gkServiceUnit, gkDropInName),
		name:    "gnome-keyring demotion drop-in",
		purpose: "demote gnome-keyring to pkcs11-only (secrets move to the private backend)",
	}}
}

// Returns the shadow in dir that hides gnome-keyring's secrets autostart entry
// (ADR 0009).
func gkAutostart(dir textfile.Dir) managedFile {
	return managedFile{
		file:    dir.File(gkAutostartName),
		name:    "gnome-keyring autostart shadow",
		purpose: "hide the gnome-keyring secrets autostart kicker (Hidden=true)",
		content: gkAutostartShadow,
	}
}

// The masks of the session gnome-keyring's service and socket units. Each is an
// empty unit file, not a /dev/null symlink, so a user's own `systemctl mask`
// stays recognisably theirs (ADR 0027).
type keyringMasks struct{ service, socket managedFile }

// Returns the masks in dir of gnome-keyring's stock units.
func gkMasks(dir systemd.UnitDir) keyringMasks {
	mask := func(u systemd.Unit) managedFile {
		return managedFile{
			file:    dir.UnitFile(u).File,
			name:    "mask of " + string(u),
			purpose: "mask the session gnome-keyring (the backend takes its place)",
			content: "",
		}
	}
	return keyringMasks{service: mask(gkServiceUnit), socket: mask(gkSocketUnit)}
}

func (m keyringMasks) writeSteps() []step {
	return append(m.service.writeSteps(), m.socket.writeSteps()...)
}

func (m keyringMasks) restoreSteps() []step {
	return append(m.service.restoreSteps(), m.socket.restoreSteps()...)
}

// What a takeover does to the session's own gnome-keyring.
type sessionKeyring interface {
	// Returns the steps that apply this treatment of gnome-keyring and undo what
	// another takeover did to it. Errors when gnome-keyring-daemon is not
	// installed.
	enterSteps(f takeoverFiles) ([]step, error)
	// Returns the unit files it adds.
	units() unitFiles
	// Returns the socket units to enable and start before the proxy.
	sockets() []systemd.Unit
	// Returns the op that starts the proxy unit after those sockets.
	proxyStart() unitOp
}

// gnome-keyring is not the provider, so the takeover leaves it alone.
type keyringUntouched struct{}

// Masks that a gnome-keyring backend left go, so the session daemon can run.
func (keyringUntouched) enterSteps(f takeoverFiles) ([]step, error) {
	return f.unmaskKeyringSteps(), nil
}
func (keyringUntouched) units() unitFiles        { return nil }
func (keyringUntouched) sockets() []systemd.Unit { return nil }
func (keyringUntouched) proxyStart() unitOp      { return opStart }

var _ sessionKeyring = keyringUntouched{}

// gnome-keyring keeps running for pkcs11 and PAM, without its secrets (ADR
// 0009), behind a backend that is not gnome-keyring.
type keyringDemoted struct{}

func (keyringDemoted) enterSteps(f takeoverFiles) ([]step, error) {
	demotion, err := f.demoteSteps()
	if err != nil {
		return nil, err
	}
	return append(f.unmaskKeyringSteps(), demotion...), nil
}
func (keyringDemoted) units() unitFiles        { return nil }
func (keyringDemoted) sockets() []systemd.Unit { return nil }
func (keyringDemoted) proxyStart() unitOp      { return opStart }

var _ sessionKeyring = keyringDemoted{}

// The session's gnome-keyring is masked, and the dispatcher relays its control
// directory to the gnome-keyring backend (ADR 0027).
type keyringRelayed struct{}

// The old demotion's drop-in goes, so an install upgrades an older takeover.
func (keyringRelayed) enterSteps(f takeoverFiles) ([]step, error) {
	steps := slices.Concat(f.dropIn.restoreSteps(), f.masks.writeSteps(), f.shadow.writeSteps())
	return append(steps, reloadStep(),
		unitStep(opStop, gkSocketUnit, "the dispatcher takes its control socket"),
		unitStep(opStop, gkServiceUnit, "the backend takes its place"),
	), nil
}

func (keyringRelayed) units() unitFiles {
	files := unitFiles{}
	for _, s := range relayedSockets {
		files[s.unit] = s.unitFile()
	}
	return files
}

func (keyringRelayed) sockets() []systemd.Unit {
	units := make([]systemd.Unit, len(relayedSockets))
	for i, s := range relayedSockets {
		units[i] = s.unit
	}
	return units
}

// A running proxy got no listeners when it started, so it restarts to take them.
func (keyringRelayed) proxyStart() unitOp { return opRestart }

var _ sessionKeyring = keyringRelayed{}

// A socket of the session's gnome-keyring control directory that the
// dispatcher listens on, and relays to the backend's (ADR 0027).
type relayedSocket struct {
	unit systemd.Unit
	name keyringrelay.Socket
}

const (
	keyringControlSocketUnit systemd.Unit = "secrets-dispatcher-keyring-control.socket"
	keyringPkcs11SocketUnit  systemd.Unit = "secrets-dispatcher-keyring-pkcs11.socket"
)

var relayedSockets = []relayedSocket{
	{keyringControlSocketUnit, keyringrelay.Control},
	{keyringPkcs11SocketUnit, keyringrelay.PKCS11},
}

const relaySocketTemplate = `[Unit]
Description=Secrets Dispatcher - relay of the session keyring %[1]s socket

[Socket]
ListenStream=%[2]s
FileDescriptorName=%[1]s
Service=` + string(proxyServiceUnit) + `
DirectoryMode=0700

[Install]
WantedBy=sockets.target
`

func (s relayedSocket) path() unixsock.Path { return s.name.In(sessionKeyringDir) }

func (s relayedSocket) unitFile() plannedUnit {
	return plannedUnit{
		content: fmt.Sprintf(relaySocketTemplate, s.name, s.path()),
		note:    "relay " + string(s.path()) + " to the backend",
	}
}

// Returns the steps that limit gnome-keyring to its pkcs11 component, and
// restart it when it runs as a unit (ADR 0009). Errors when
// gnome-keyring-daemon is not installed.
func (f takeoverFiles) demoteSteps() ([]step, error) {
	demoted, err := gkDaemonCommand("pkcs11", sessionKeyringDir)
	if err != nil {
		return nil, err
	}
	steps := []step{f.dropIn.writeStep(fmt.Sprintf(gkDropInTemplate, demoted.ExecLine()))}
	steps = append(steps, f.shadow.writeSteps()...)
	return append(steps, restartKeyringSteps("restart without the secrets component")...), nil
}

// Returns the command that runs gnome-keyring-daemon in the foreground with
// components, on the control directory dir. Errors when gnome-keyring-daemon
// is not installed.
func gkDaemonCommand(components string, dir unixsock.Dir) (systemd.Command, error) {
	path, err := findProgram("gnome-keyring-daemon")
	if err != nil {
		return nil, err
	}
	return systemd.NewCommand(path, "--foreground", "--components="+components, "--control-directory="+dir.String()), nil
}

// Returns the steps that take the masks of gnome-keyring's units away, and
// start it again. Returns none when no mask is ours.
func (f takeoverFiles) unmaskKeyringSteps() []step {
	steps := f.masks.restoreSteps()
	if len(steps) == 0 {
		return nil
	}
	return append(steps, startKeyringSteps()...)
}

// Returns the steps that undo the takeover of gnome-keyring that f holds, and
// start gnome-keyring with all its components. Returns none when f holds none.
func (f takeoverFiles) restoreKeyringSteps() []step { return f.keyringTakeover().restoreSteps(f) }

// Returns the takeover of gnome-keyring that the files in place make.
func (f takeoverFiles) keyringTakeover() keyringTakeover {
	switch placed := (keyringPlacement{
		dropIn:      f.dropIn.present(),
		serviceMask: f.masks.service.present(),
		socketMask:  f.masks.socket.present(),
		shadow:      f.shadow.present(),
	}); placed {
	case keyringPlacement{}:
		return noKeyringTakeover{}
	case keyringPlacement{dropIn: true, shadow: true}:
		return keyringDemotion{}
	case keyringPlacement{serviceMask: true, socketMask: true, shadow: true}:
		return keyringMasking{}
	default:
		return mixedKeyringTakeover{placed}
	}
}

// Which files of a takeover of gnome-keyring are in place.
type keyringPlacement struct{ dropIn, serviceMask, socketMask, shadow bool }

// What a takeover did to the session's gnome-keyring, as the files in place show.
type keyringTakeover interface {
	// Returns the state that status reports, in a word.
	state() string
	// Returns the problems that status reports.
	problems() []string
	// Returns the steps that undo the takeover and start gnome-keyring with all
	// its components.
	restoreSteps(f takeoverFiles) []step
}

// No takeover changed gnome-keyring.
type noKeyringTakeover struct{}

func (noKeyringTakeover) state() string                     { return "untouched" }
func (noKeyringTakeover) problems() []string                { return nil }
func (noKeyringTakeover) restoreSteps(takeoverFiles) []step { return nil }

var _ keyringTakeover = noKeyringTakeover{}

// gnome-keyring runs without its secrets component (ADR 0009).
type keyringDemotion struct{}

func (keyringDemotion) state() string      { return "demoted" }
func (keyringDemotion) problems() []string { return nil }
func (keyringDemotion) restoreSteps(f takeoverFiles) []step {
	return slices.Concat(f.dropIn.restoreSteps(), f.shadow.restoreSteps(), restartKeyringSteps("restart with all components"))
}

var _ keyringTakeover = keyringDemotion{}

// gnome-keyring's units are masked (ADR 0027).
type keyringMasking struct{}

func (keyringMasking) state() string      { return "masked" }
func (keyringMasking) problems() []string { return nil }
func (keyringMasking) restoreSteps(f takeoverFiles) []step {
	return append(f.shadow.restoreSteps(), f.unmaskKeyringSteps()...)
}

var _ keyringTakeover = keyringMasking{}

// Some files of a takeover are in place, and they make neither a demotion nor
// a masking.
type mixedKeyringTakeover struct{ placed keyringPlacement }

func (mixedKeyringTakeover) state() string { return "inconsistent" }

func (m mixedKeyringTakeover) problems() []string {
	return []string{fmt.Sprintf("gnome-keyring takeover is inconsistent (drop-in: %v, service mask: %v, socket mask: %v, autostart shadow: %v) — reinstall or uninstall to converge",
		m.placed.dropIn, m.placed.serviceMask, m.placed.socketMask, m.placed.shadow)}
}

// A mix may leave gnome-keyring demoted and running, or masked and stopped, so
// the steps both restart and start it.
func (mixedKeyringTakeover) restoreSteps(f takeoverFiles) []step {
	return append(keyringDemotion{}.restoreSteps(f), f.unmaskKeyringSteps()...)
}

var _ keyringTakeover = mixedKeyringTakeover{}

// Returns the steps that reload the unit files and start the session's
// gnome-keyring as it starts at login.
func startKeyringSteps() []step {
	return []step{
		reloadStep(),
		startIfPresentStep(gkSocketUnit, "the session gnome-keyring is back"),
		startIfPresentStep(gkServiceUnit, ""),
	}
}

// Returns the steps that reload the unit files and restart gnome-keyring if it
// is running. The dry run shows the given note beside the restart.
func restartKeyringSteps(note string) []step {
	return []step{reloadStep(), unitStep(opTryRestart, gkServiceUnit, note)}
}

// Returns the step that starts u. A failure, such as no such unit on this
// desktop, prints a note and does not stop the steps after it.
func startIfPresentStep(u systemd.Unit, note string) step {
	return step{Change{changeRun, opStart.commandFor(u), note}, func(ctx context.Context, h host) error {
		if err := h.start(ctx, u); err != nil {
			h.note(err)
		}
		return nil
	}}
}
