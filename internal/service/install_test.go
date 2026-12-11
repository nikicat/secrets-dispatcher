package service

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// --- test helpers ---

func mockLookPath(t *testing.T, fn func(string) (string, error)) {
	t.Helper()
	testutil.Swap(t, &lookPathFunc, fn)
}

func defaultLookPath(name string) (string, error) {
	return "/usr/bin/" + name, nil
}

// --- remote mode ---

func TestInstallRemoteWritesProxyUnit(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	content, err := dir.UnitFile(proxyServiceUnit).Read()
	require.NoError(t, err, "read proxy unit")
	assert.Contains(t, content, "ExecStart=")
	assert.Contains(t, content, "serve --config")
	assert.Contains(t, content, "WantedBy=graphical-session.target", "proxy unit missing WantedBy=graphical-session.target")
	// Remote mode: no Requires on backend.
	assert.NotContains(t, content, "Requires=", "remote proxy unit should not have Requires=")

	// Private-bus units should NOT exist.
	for _, name := range privateBackendUnits {
		assert.False(t, dir.UnitFile(name).Exists(), "stale unit %s should not exist in remote mode", name)
	}
}

func TestInstallRemoteConfig(t *testing.T) {
	tempXDG(t)

	mockUnits(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	cfg := installedConfig(t)

	assert.Equal(t, config.UpstreamConfig{Bus: config.SessionBus{}}, cfg.Serve.Upstream)
	assert.Equal(t, []config.BusConfig{{Bus: config.Sockets{Dir: fakeRuntimeDir + "/secrets-dispatcher/sockets"}}}, cfg.Serve.Downstream)
}

func TestInstallRemoteUnitCalls(t *testing.T) {
	tempXDG(t)

	units := mockUnits(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	expected := []unitCall{
		{opReload, ""},
		{opEnable, proxyServiceUnit},
	}
	assert.Equal(t, expected, units.calls)
}

func TestInstallRemoteWithStart(t *testing.T) {
	tempXDG(t)

	units := mockUnits(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote), Start: true}))

	expected := []unitCall{
		{opReload, ""},
		{opEnable, proxyServiceUnit},
		{opStart, proxyServiceUnit},
	}
	assert.Equal(t, expected, units.calls)
}

func TestInstallCustomConfigPath(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)

	customConfig := filepath.Join(t.TempDir(), "custom", "config.yaml")
	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote), Config: config.Path(customConfig)}))

	// Config should be written to custom path.
	require.FileExists(t, customConfig, "custom config not written")

	// ExecStart should reference the custom path.
	unit := dir.UnitFile(proxyServiceUnit)
	content := readFile(t, unit.File)
	assert.Contains(t, content, "--config "+customConfig, "ExecStart should reference custom config path")
}

// --- local mode ---

func TestInstallLocalWritesAllUnits(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	for _, name := range allUnitNames {
		assert.Equal(t, !slices.Contains(gnomeKeyringUnits, name), dir.UnitFile(name).Exists(), "unit file %s", name)
	}

	// Socket unit.
	content := readFile(t, dir.UnitFile(busSocketUnit).File)
	assert.Contains(t, content, "ListenStream=%t/secrets-dispatcher/backend-bus.sock", "socket unit wrong ListenStream")
	assert.Contains(t, content, "WantedBy=sockets.target", "socket unit missing WantedBy=sockets.target")

	// Bus service.
	content = readFile(t, dir.UnitFile(busServiceUnit).File)
	assert.Contains(t, content, "/usr/bin/dbus-daemon --session --nofork --nopidfile --address=systemd:", "bus service wrong ExecStart")

	// Backend service.
	content = readFile(t, dir.UnitFile(backendServiceUnit).File)
	assert.Contains(t, content, "ExecStart=/usr/bin/gopass-secret service --bus-address", "backend service wrong ExecStart")
	assert.Contains(t, content, "Requires=secrets-dispatcher-bus.socket", "backend service missing Requires")

	// Proxy service (local variant).
	content = readFile(t, dir.UnitFile(proxyServiceUnit).File)
	assert.Contains(t, content, "serve --config", "proxy service missing 'serve --config'")
	assert.Contains(t, content, "Requires=secrets-dispatcher-backend.service", "proxy service missing Requires=backend")
}

func TestInstallLocalConfig(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	cfg := installedConfig(t)

	assert.Equal(t, config.UpstreamConfig{Bus: config.Socket{Path: fakeRuntimeDir + "/secrets-dispatcher/backend-bus.sock"}}, cfg.Serve.Upstream)
	assert.Equal(t, []config.BusConfig{{Bus: config.SessionBus{}}}, cfg.Serve.Downstream)
}

func TestInstallLocalUnitCalls(t *testing.T) {
	tempXDG(t)

	units := mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	expected := []unitCall{
		{opReload, ""},
		{opEnable, busSocketUnit},
		{opEnable, proxyServiceUnit},
	}
	assert.Equal(t, expected, units.calls)
}

func TestInstallLocalWithStart(t *testing.T) {
	tempXDG(t)

	units := mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)
	shortOwnerWait(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal), Start: true}))

	expected := []unitCall{
		{opReload, ""},
		{opEnable, busSocketUnit},
		{opEnable, proxyServiceUnit},
		{opStart, busSocketUnit},
		{opStart, proxyServiceUnit},
	}
	assert.Equal(t, expected, units.calls)
}

// --- full mode ---

func TestInstallFullConfig(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeFull)}))

	cfg := installedConfig(t)

	assert.Equal(t, config.UpstreamConfig{Bus: config.Socket{Path: fakeRuntimeDir + "/secrets-dispatcher/backend-bus.sock"}}, cfg.Serve.Upstream)
	assert.Equal(t, []config.BusConfig{
		{Bus: config.SessionBus{}},
		{Bus: config.Sockets{Dir: fakeRuntimeDir + "/secrets-dispatcher/sockets"}},
	}, cfg.Serve.Downstream)
}

func TestReinstallKeepsInstalledMode(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeFull)}))
	full := installedConfig(t).Serve.TopologyConfig

	require.NoError(t, Install(t.Context(), Options{}))

	assert.Equal(t, full, installedConfig(t).Serve.TopologyConfig)
}

func TestInstallFullWritesAllUnits(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeFull)}))

	for _, name := range allUnitNames {
		assert.Equal(t, !slices.Contains(gnomeKeyringUnits, name), dir.UnitFile(name).Exists(), "unit file %s", name)
	}
}

// --- gnome-keyring backend (ADR 0027) ---

// Fakes a desktop where gnome-keyring owns org.freedesktop.secrets.
func onGnomeKeyring(t *testing.T) {
	t.Helper()
	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")
}

func TestInstallGnomeKeyringWritesRelayUnits(t *testing.T) {
	l := tempLayout(t)
	mockUnits(t)
	onGnomeKeyring(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	for _, name := range allUnitNames {
		assert.True(t, l.unitDir.UnitFile(name).Exists(), "unit file %s not found", name)
	}
	assert.Equal(t, `[Unit]
Description=Secrets Dispatcher - relay of the session keyring control socket

[Socket]
ListenStream=%t/keyring/control
FileDescriptorName=control
Service=secrets-dispatcher.service
DirectoryMode=0700

[Install]
WantedBy=sockets.target
`, readFile(t, l.unitDir.UnitFile(keyringControlSocketUnit).File))
	pkcs11 := readFile(t, l.unitDir.UnitFile(keyringPkcs11SocketUnit).File)
	assert.Contains(t, pkcs11, "ListenStream=%t/keyring/pkcs11\nFileDescriptorName=pkcs11\n")

	assert.Equal(t, `[Unit]
Description=Secrets Dispatcher - control socket of the gnome-keyring backend

[Socket]
Priority=6
Backlog=5
ListenStream=%t/secrets-dispatcher/keyring/control
DirectoryMode=0700
Service=secrets-dispatcher-backend.service

[Install]
WantedBy=sockets.target
`, readFile(t, l.unitDir.UnitFile(backendSocketUnit).File))
	assert.Equal(t, `[Unit]
Description=Secrets Dispatcher - Secret Service backend
Requires=secrets-dispatcher-bus.socket secrets-dispatcher-backend.socket
After=secrets-dispatcher-bus.socket secrets-dispatcher-backend.socket

[Service]
Type=simple
ExecStart=/usr/bin/gnome-keyring-daemon --foreground --components=secrets,pkcs11 --control-directory=%t/secrets-dispatcher/keyring
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/secrets-dispatcher/backend-bus.sock
`, readFile(t, l.unitDir.UnitFile(backendServiceUnit).File))

	for _, mask := range []managedFile{l.files.serviceMask, l.files.socketMask} {
		assert.Empty(t, readFile(t, mask.file), "an empty unit file masks %s", mask.file)
		assert.True(t, mask.present())
	}
	assert.True(t, l.files.shadow.present())
	assert.False(t, l.files.dropIn.present(), "no demotion")
}

func TestInstallGnomeKeyringUnitCalls(t *testing.T) {
	tempXDG(t)
	units := mockUnits(t)
	onGnomeKeyring(t)
	shortOwnerWait(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal), Start: true}))

	assert.Equal(t, []unitCall{
		{opReload, ""},
		{opStop, gkSocketUnit},
		{opStop, gkServiceUnit},
		{opReload, ""},
		{opEnable, busSocketUnit},
		{opEnable, keyringControlSocketUnit},
		{opEnable, keyringPkcs11SocketUnit},
		{opEnable, proxyServiceUnit},
		{opStart, busSocketUnit},
		{opStart, keyringControlSocketUnit},
		{opStart, keyringPkcs11SocketUnit},
		// A proxy that already runs has no keyring sockets until it restarts.
		{opRestart, proxyServiceUnit},
	}, units.calls)
}

// An install over an older takeover of gnome-keyring replaces its demotion
// with the masks.
func TestInstallGnomeKeyringUpgradesDemotion(t *testing.T) {
	files := tempTakeoverFiles(t)
	mockUnits(t)
	onGnomeKeyring(t)
	files.place(t)
	// The dispatcher owns the name on a reinstall.
	mockExePath(t, "/usr/bin/secrets-dispatcher")

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal), Backend: new(BackendGnomeKeyring)}))

	assert.False(t, files.dropIn.present(), "the old drop-in is gone")
	assert.NoDirExists(t, files.dropIn.file.Dir().String())
	assert.True(t, files.serviceMask.present())
	assert.True(t, files.socketMask.present())
	assert.True(t, files.shadow.present())
}

// gopass behind gnome-keyring keeps ADR 0009's demotion.
func TestInstallGopassOverGnomeKeyringDemotes(t *testing.T) {
	l := tempLayout(t)
	mockUnits(t)
	onGnomeKeyring(t)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal), Backend: new(BackendGopass)}))

	assert.True(t, l.files.dropIn.present())
	assert.False(t, l.files.serviceMask.file.Exists())
	assert.False(t, l.files.socketMask.file.Exists())
	for _, u := range gnomeKeyringUnits {
		assert.False(t, l.unitDir.UnitFile(u).Exists(), u)
	}
}

func TestUninstallGnomeKeyringRestoresStockUnits(t *testing.T) {
	tempXDG(t)
	units := mockUnits(t)
	onGnomeKeyring(t)
	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))
	l, err := locateLayout()
	require.NoError(t, err)
	units.calls = nil

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	assert.Empty(t, l.installed())
	l.files.assertAbsent(t)
	assert.NoFileExists(t, l.files.serviceMask.file.String())
	assert.NoFileExists(t, l.files.socketMask.file.String())
	n := len(units.calls)
	require.GreaterOrEqual(t, n, 3)
	assert.Equal(t, []unitCall{{opReload, ""}, {opStart, gkSocketUnit}, {opStart, gkServiceUnit}}, units.calls[n-4:n-1],
		"the stock units start again before the last reload")
}

// --- config preservation ---

func TestInstallPreservesExistingConfig(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	// Pre-write a config with custom settings.
	initial := config.Config{
		Listen:   "0.0.0.0:9999",
		StateDir: "/custom/state",
		Serve: config.ServeConfig{
			LogLevel: "debug",
		},
	}
	require.NoError(t, defaultConfigFile(t).Save(&initial))

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	cfg := installedConfig(t)

	// Topology should be updated.
	assert.IsType(t, config.Socket{}, cfg.Serve.Upstream.Bus, "upstream")

	// Other settings should be preserved.
	assert.Equal(t, config.ListenAddr("0.0.0.0:9999"), cfg.Listen)
	assert.Equal(t, config.StateDir("/custom/state"), cfg.StateDir)
	assert.Equal(t, config.LogLevel("debug"), cfg.Serve.LogLevel)
}

// --- mode switching ---

func TestInstallSwitchLocalToRemoteRemovesStaleUnits(t *testing.T) {
	dir := tempLayout(t).unitDir

	units := mockUnits(t)

	// As a previous local install left them.
	for _, name := range allUnitNames {
		require.NoError(t, dir.UnitFile(name).Write("previous"))
	}

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	// Only proxy unit should remain.
	assert.True(t, dir.UnitFile(proxyServiceUnit).Exists(), "proxy unit should exist")
	for _, name := range privateBackendUnits {
		assert.False(t, dir.UnitFile(name).Exists(), "stale unit %s should have been removed", name)
	}

	// Verify stop+disable were called for stale units.
	for _, name := range privateBackendUnits {
		assert.Contains(t, units.calls, unitCall{opStop, name}, "missing stop call for %s", name)
		assert.Contains(t, units.calls, unitCall{opDisable, name}, "missing disable call for %s", name)
	}
}

// --- backend resolution ---

func TestInstallLocalAutoDetectsBackend(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)
	mockSession(t, 0)
	mockLookPath(t, func(name string) (string, error) {
		switch name {
		case "dbus-daemon":
			return "/usr/bin/dbus-daemon", nil
		case "gopass-secret":
			return "/opt/bin/gopass-secret", nil
		default:
			return "", fmt.Errorf("not found: %s", name)
		}
	})

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	content := readFile(t, dir.UnitFile(backendServiceUnit).File)
	assert.Contains(t, content, "ExecStart=/opt/bin/gopass-secret service", "should use auto-detected backend path")
}

func TestInstallLocalBackendCommand(t *testing.T) {
	dir := tempLayout(t).unitDir

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal), Backend: &Backend{backendCommand("/custom/backend")}}))

	content := readFile(t, dir.UnitFile(backendServiceUnit).File)
	assert.Contains(t, content, "ExecStart=/custom/backend", "should use explicit backend path")
}

// --- error cases ---

func TestInstallBackendNotFound(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockSession(t, 0)
	mockLookPath(t, func(name string) (string, error) {
		if name == "dbus-daemon" {
			return "/usr/bin/dbus-daemon", nil
		}
		return "", fmt.Errorf("not found: %s", name)
	})

	err := Install(t.Context(), Options{Mode: new(ModeLocal)})
	require.ErrorContains(t, err, "gopass-secret")
}

func TestInstallDbusDaemonNotFound(t *testing.T) {
	tempXDG(t)

	mockUnits(t)
	mockSession(t, 0)
	mockLookPath(t, func(name string) (string, error) {
		return "", fmt.Errorf("not found: %s", name)
	})

	err := Install(t.Context(), Options{Mode: new(ModeLocal)})
	require.ErrorContains(t, err, "dbus-daemon")
}

func TestInstallMissingRuntimeDir(t *testing.T) {
	tempXDGWithoutRuntime(t)

	mockUnits(t)

	err := Install(t.Context(), Options{Mode: new(ModeRemote)})
	require.ErrorIs(t, err, config.ErrNoRuntimeDir)
}

func TestInstallRejectsUnknownMode(t *testing.T) {
	unitDir := tempLayout(t).unitDir
	units := mockUnits(t)

	installed := unitDir.UnitFile(proxyServiceUnit)
	require.NoError(t, installed.Write("installed"))

	mode := Mode("bogus")
	_, err := Plan(t.Context(), Options{Mode: &mode})
	require.ErrorContains(t, err, "mode must be")
	require.ErrorContains(t, Install(t.Context(), Options{Mode: &mode}), "mode must be")

	for _, u := range allUnitNames {
		assert.Equal(t, u == proxyServiceUnit, unitDir.UnitFile(u).Exists(), u)
	}
	content, err := installed.Read()
	require.NoError(t, err)
	assert.Equal(t, "installed", content)
	assert.Empty(t, units.calls)
}

func TestInstallRejectsBackendForRemote(t *testing.T) {
	tmpDir := tempXDG(t)
	units := mockUnits(t)
	opts := Options{Mode: new(ModeRemote), Backend: new(BackendGopass)}

	_, err := Plan(t.Context(), opts)
	require.ErrorContains(t, err, "only to local and full modes")
	require.ErrorContains(t, Install(t.Context(), opts), "only to local and full modes")

	assert.NoDirExists(t, filepath.Join(tmpDir, "systemd"))
	assert.NoDirExists(t, filepath.Join(tmpDir, "secrets-dispatcher"))
	assert.Empty(t, units.calls)
}

// --- uninstall ---

func TestUninstall(t *testing.T) {
	dir := tempLayout(t).unitDir

	// Create a single unit file (remote mode).
	unit := dir.UnitFile(proxyServiceUnit)
	require.NoError(t, unit.Write("fake"))

	units := mockUnits(t)

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	assert.False(t, unit.Exists(), "unit file should have been removed")

	var expected []unitCall
	for _, name := range allUnitNames {
		expected = append(expected, unitCall{opStop, name}, unitCall{opDisable, name})
	}
	expected = append(expected, unitCall{opReload, ""})
	assert.Equal(t, expected, units.calls)
}

func TestUninstallAllUnits(t *testing.T) {
	dir := tempLayout(t).unitDir

	for _, name := range allUnitNames {
		require.NoError(t, dir.UnitFile(name).Write("fake"))
	}

	mockUnits(t)

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	for _, name := range allUnitNames {
		assert.False(t, dir.UnitFile(name).Exists(), "unit file %s should have been removed", name)
	}
}

// --- D-Bus activation masking ---

func TestInstallLocalMasksDBusActivation(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	// Pre-create an existing D-Bus activation file.
	origContent := "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gopass-secret-service\n"
	require.NoError(t, mask.file.Write(origContent))

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	assert.Equal(t, dbusActivationMask, readFile(t, mask.file), "the mask is in place")
	assert.Equal(t, origContent, readFile(t, mask.backup()), "the backup keeps the original")
}

func TestInstallLocalMaskIdempotent(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	// Pre-create mask + backup (simulating previous install).
	require.NoError(t, mask.file.Write(dbusActivationMask))
	origContent := "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gopass\n"
	require.NoError(t, mask.backup().Write(origContent))

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	assert.Equal(t, dbusActivationMask, readFile(t, mask.file), "the mask stays")
	assert.Equal(t, origContent, readFile(t, mask.backup()), "the backup is not overwritten with the mask")
}

func TestInstallLocalReplacesFormerMask(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 0)

	require.NoError(t, mask.file.Write(formerDBusActivationMask))

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))

	assert.Equal(t, dbusActivationMask, readFile(t, mask.file), "the mask is the current one")
	assert.False(t, mask.backup().Exists(), "the former mask is ours, not backed up")
}

func TestInstallRemoteUnmasks(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)

	// Pre-create mask + backup.
	require.NoError(t, mask.file.Write(dbusActivationMask))
	origContent := "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gopass\n"
	require.NoError(t, mask.backup().Write(origContent))

	bus := mockSession(t, 0)

	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	assert.Equal(t, origContent, readFile(t, mask.file), "the original is restored")
	assert.False(t, mask.backup().Exists(), "the backup is gone after the restore")
	assert.NotZero(t, bus.reloads, "D-Bus reloads its config")
}

func TestUninstallUnmasks(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockSession(t, 0)

	// Pre-create mask + backup.
	require.NoError(t, mask.file.Write(dbusActivationMask))
	origContent := "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gopass\n"
	require.NoError(t, mask.backup().Write(origContent))

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	assert.Equal(t, origContent, readFile(t, mask.file), "the original is restored")
	assert.False(t, mask.backup().Exists(), "the backup is gone after the restore")
}

func TestUninstallUnmasksBeforeStopping(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	units := mockUnits(t)
	mockSession(t, 0)
	require.NoError(t, mask.file.Write(dbusActivationMask))
	var maskedAtStop []bool
	units.observe = func(c unitCall) {
		if c.op == opStop {
			maskedAtStop = append(maskedAtStop, mask.file.Exists())
		}
	}

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	require.NotEmpty(t, maskedAtStop)
	assert.False(t, maskedAtStop[0], "the mask is gone before the first unit stops")
}

func TestUninstallRemovesFormerMask(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockSession(t, 0)
	require.NoError(t, mask.file.Write(formerDBusActivationMask))

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	assert.False(t, mask.file.Exists(), "the former mask is ours and goes")
}

func TestUnmaskNoBackupRemovesMask(t *testing.T) {
	mask := tempTakeoverFiles(t).mask

	mockUnits(t)
	mockSession(t, 0)

	// Pre-create mask WITHOUT backup.
	require.NoError(t, mask.file.Write(dbusActivationMask))

	require.NoError(t, Uninstall(t.Context(), NarrateMilestones))

	assert.False(t, mask.file.Exists(), "the mask goes when no backup exists")
}

// --- output verbosity ---

// Returns what fn printed to stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	defer func() { os.Stdout = orig }()
	fn()
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

func TestInstallQuietByDefault(t *testing.T) {
	tempXDG(t)
	mockUnits(t)

	out := captureStdout(t, func() {
		require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))
	})

	assert.NotContains(t, out, "Wrote "+string(proxyServiceUnit)+": ")
	assert.NotContains(t, out, "Wrote config:")
	assert.NotContains(t, out, "Enabled ")
	assert.NotContains(t, out, "Created symlink")
}

func TestInstallVerboseNarratesChanges(t *testing.T) {
	tempXDG(t)
	units := mockUnits(t)

	out := captureStdout(t, func() {
		require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote), Narration: NarrateChanges}))
	})

	assert.Contains(t, out, "Wrote "+string(proxyServiceUnit)+": ")
	assert.Contains(t, out, "Wrote config:")
	assert.Contains(t, out, "Enabled "+string(proxyServiceUnit))
	assert.Contains(t, out, "Created symlink /wants/"+string(proxyServiceUnit)+" → /units/"+string(proxyServiceUnit)+".\n")
	assert.True(t, units.closed)
}

func TestUninstallQuietByDefault(t *testing.T) {
	tempXDG(t)
	mockUnits(t)
	mockSession(t, 0)
	require.NoError(t, Install(t.Context(), Options{Mode: new(ModeRemote)}))

	out := captureStdout(t, func() {
		require.NoError(t, Uninstall(t.Context(), NarrateMilestones))
	})

	assert.NotContains(t, out, "Removed ")
}

func TestRestartProxy(t *testing.T) {
	units := mockUnits(t)

	require.NoError(t, RestartProxy(t.Context()))

	assert.Equal(t, []unitCall{{opRestart, proxyServiceUnit}}, units.calls)
}
