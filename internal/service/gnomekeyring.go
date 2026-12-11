package service

import (
	"context"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/config"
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

// The socket in a gnome-keyring control directory that PAM sends the login
// password to.
const keyringControlSocket = "control"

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

// systemd treats an empty unit file as a mask, and unlike a /dev/null
// symlink it is not what `systemctl mask` leaves, so it is ours (ADR 0027).
const gkUnitMask = ""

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

// Returns the mask in dir of gnome-keyring's unit u (ADR 0027).
func gkMask(dir systemd.UnitDir, u systemd.Unit) managedFile {
	return managedFile{
		file:    dir.UnitFile(u).File,
		name:    "mask of " + string(u),
		purpose: "mask the session gnome-keyring (the backend takes its place)",
		content: gkUnitMask,
	}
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
	steps := slices.Concat(f.dropIn.restoreSteps(), f.serviceMask.writeSteps(), f.socketMask.writeSteps(), f.shadow.writeSteps())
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
	// The socket's file name in both control directories, and the name serve
	// takes its listener by.
	name string
}

const (
	keyringControlSocketUnit systemd.Unit = "secrets-dispatcher-keyring-control.socket"
	keyringPkcs11SocketUnit  systemd.Unit = "secrets-dispatcher-keyring-pkcs11.socket"
)

var relayedSockets = []relayedSocket{
	{keyringControlSocketUnit, keyringControlSocket},
	{keyringPkcs11SocketUnit, "pkcs11"},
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

func (s relayedSocket) unitFile() plannedUnit {
	return plannedUnit{
		content: fmt.Sprintf(relaySocketTemplate, s.name, sessionKeyringDir.Path(s.name)),
		note:    "relay " + string(sessionKeyringDir.Path(s.name)) + " to the backend",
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
	steps := append(f.serviceMask.restoreSteps(), f.socketMask.restoreSteps()...)
	if len(steps) == 0 {
		return nil
	}
	return append(append(steps, reloadStep()), startKeyringSteps()...)
}

func (f takeoverFiles) keyringMasked() bool { return f.serviceMask.present() || f.socketMask.present() }

// Returns the steps that undo demoteSteps or the masks, and start
// gnome-keyring with all its components (ADR 0009, ADR 0027). Returns none
// when no file of a takeover of gnome-keyring is ours.
func (f takeoverFiles) restoreKeyringSteps() []step {
	steps := slices.Concat(f.dropIn.restoreSteps(), f.serviceMask.restoreSteps(), f.socketMask.restoreSteps(), f.shadow.restoreSteps())
	switch {
	case len(steps) == 0:
		return nil
	case f.keyringMasked():
		return append(append(steps, reloadStep()), startKeyringSteps()...)
	}
	return append(steps, restartKeyringSteps("restart with all components")...)
}

// Returns the steps that start the session's gnome-keyring as it starts at
// login.
func startKeyringSteps() []step {
	return []step{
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
		if err := h.units.Unit(u).Start(ctx); err != nil {
			fmt.Printf("note: %v\n", err)
			return nil
		}
		h.narration.printf("Started %s\n", u)
		return nil
	}}
}
