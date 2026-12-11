package service

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// Returns the position of the first change with op whose target contains
// targetSubstr, or -1 when there is none.
func changeIndex(changes []Change, op changeOp, targetSubstr string) int {
	for i, c := range changes {
		if c.Op == op && strings.Contains(c.Target, targetSubstr) {
			return i
		}
	}
	return -1
}

// Returns each change as one "op|target|note" row, for comparing in a test.
func changeRows(changes []Change) []string {
	rows := make([]string, len(changes))
	for i, c := range changes {
		rows[i] = string(c.Op) + "|" + c.Target + "|" + c.Note
	}
	return rows
}

func TestPlanLocalGnomeKeyringTakeoverOrder(t *testing.T) {
	tmpDir := tempXDG(t)

	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")

	changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal), Start: true})
	require.NoError(t, err)

	config := changeIndex(changes, changeWrite, "config.yaml")
	mask := changeIndex(changes, changeWrite, dbusServiceFile)
	serviceMask := changeIndex(changes, changeWrite, string(gkServiceUnit))
	socketMask := changeIndex(changes, changeWrite, string(gkSocketUnit))
	shadow := changeIndex(changes, changeWrite, gkAutostartName)
	stopSocket := changeIndex(changes, changeRun, opStop.commandFor(gkSocketUnit))
	sigterm := changeIndex(changes, changeSignal, "pid 4242")
	relayUnit := changeIndex(changes, changeWrite, string(keyringControlSocketUnit))
	proxyUnit := changeIndex(changes, changeWrite, string(proxyServiceUnit))
	startRelay := changeIndex(changes, changeRun, opStart.commandFor(keyringControlSocketUnit))
	start := changeIndex(changes, changeRun, opRestart.commandFor(proxyServiceUnit))

	for name, idx := range map[string]int{
		"config": config, "mask": mask, "service mask": serviceMask, "socket mask": socketMask,
		"shadow": shadow, "stop socket": stopSocket, "sigterm": sigterm, "relay unit": relayUnit,
		"proxy unit": proxyUnit, "start relay": startRelay, "start": start,
	} {
		require.GreaterOrEqual(t, idx, 0, "missing %s change in plan: %v", name, changes)
	}

	assert.Less(t, config, mask)
	assert.Less(t, mask, serviceMask)
	assert.Less(t, serviceMask, socketMask)
	assert.Less(t, socketMask, shadow)
	assert.Less(t, shadow, stopSocket)
	assert.Less(t, stopSocket, sigterm)
	assert.Less(t, sigterm, relayUnit)
	assert.Less(t, relayUnit, proxyUnit)
	assert.Less(t, proxyUnit, startRelay)
	assert.Less(t, startRelay, start)
	assert.Equal(t, -1, changeIndex(changes, changeWrite, gkDropInName), "no demotion")

	// A plan must not touch the filesystem.
	entries, err := os.ReadDir(tmpDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "Plan created files")
}

func TestPlanSurfacesResolvedBackend(t *testing.T) {
	tempXDG(t)

	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")

	changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal)})
	require.NoError(t, err)

	idx := changeIndex(changes, changeWrite, string(backendServiceUnit))
	require.GreaterOrEqual(t, idx, 0)
	assert.Equal(t, "private backend: /usr/bin/gnome-keyring-daemon --foreground --components=secrets,pkcs11 --control-directory=%t/secrets-dispatcher/keyring", changes[idx].Note)
}

func TestPlanRemoteMinimal(t *testing.T) {
	tempXDG(t)

	mockSession(t, 0)

	changes, err := Plan(t.Context(), Options{Mode: new(ModeRemote)})
	require.NoError(t, err)

	assert.GreaterOrEqual(t, changeIndex(changes, changeWrite, string(proxyServiceUnit)), 0)
	assert.Equal(t, -1, changeIndex(changes, changeWrite, dbusServiceFile), "remote mode must not mask")
	assert.Equal(t, -1, changeIndex(changes, changeSignal, ""), "remote mode must not signal anyone")
	for _, c := range changes {
		assert.NotContains(t, c.Target, "bus.socket", "remote mode must not install the private bus")
	}
}

func TestPlanRemoteReversesTakeoverState(t *testing.T) {
	files := tempTakeoverFiles(t)

	mockSession(t, 0)

	// Simulate a previous takeover: our mask, drop-in, and autostart shadow.
	files.place(t)

	changes, err := Plan(t.Context(), Options{Mode: new(ModeRemote)})
	require.NoError(t, err)

	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, dbusServiceFile), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, gkDropInName), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, gkAutostartName), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRun, opTryRestart.commandFor(gkServiceUnit)), 0)

	// Reading state must not modify it.
	assert.True(t, files.mask.file.Exists())
}

func TestPlannedWritesLandOnDisk(t *testing.T) {
	tempXDG(t)

	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")
	mockUnits(t)
	shortOwnerWait(t)

	opts := Options{Mode: new(ModeLocal), Start: true}
	changes, err := Plan(t.Context(), opts)
	require.NoError(t, err)

	require.NoError(t, Install(t.Context(), opts))

	for _, c := range changes {
		if c.Op == changeWrite {
			assert.FileExists(t, c.Target, "planned write did not happen: %s", c)
		}
	}
}

// The dry run lists the demotion's changes, in Install's order (ADR 0009).
func TestPlanTakeoverFileChanges(t *testing.T) {
	files := tempTakeoverFiles(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")

	mask, dropIn, shadow := files.mask.file.String(), files.dropIn.file.String(), files.shadow.file.String()
	maskBackup, shadowBackup := files.mask.backup().String(), files.shadow.backup().String()
	require.NoError(t, files.mask.file.Write("foreign"))
	require.NoError(t, files.shadow.file.Write("foreign"))
	changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal), Backend: new(BackendGopass)})
	require.NoError(t, err)
	sigterm := changeIndex(changes, changeSignal, "pid 4242")
	require.Positive(t, sigterm, "missing sigterm in plan: %v", changes)
	assert.Equal(t, []string{
		"backup|" + mask + "|-> " + maskBackup,
		"write|" + mask + "|mask D-Bus activation of org.freedesktop.secrets",
		"run|" + reloadConfigCommand + "|reread the D-Bus activation files",
		"write|" + dropIn + "|demote gnome-keyring to pkcs11-only (secrets move to the private backend)",
		"backup|" + shadow + "|-> " + shadowBackup,
		"write|" + shadow + "|hide the gnome-keyring secrets autostart kicker (Hidden=true)",
		"run|systemctl --user daemon-reload|",
		"run|systemctl --user try-restart gnome-keyring-daemon.service|restart without the secrets component",
		"signal|SIGTERM -> pid 4242 (gnome-keyring)|current owner of org.freedesktop.secrets",
	}, changeRows(changes)[1:sigterm+1])

	// Plan remote after a takeover. The foreign mask from above is backed up
	// when place writes ours. The shadow is removed first, so it has no backup.
	require.NoError(t, files.shadow.file.Remove())
	files.place(t)
	changes, err = Plan(t.Context(), Options{Mode: new(ModeRemote)})
	require.NoError(t, err)
	restart := changeIndex(changes, changeRun, opTryRestart.commandFor(gkServiceUnit))
	require.Positive(t, restart, "missing restart in plan: %v", changes)
	assert.Equal(t, []string{
		"restore|" + maskBackup + "|-> " + mask,
		"run|" + reloadConfigCommand + "|reread the D-Bus activation files",
		"remove|" + dropIn + "|gnome-keyring demotion drop-in",
		"remove|" + shadow + "|gnome-keyring autostart shadow",
		"run|systemctl --user daemon-reload|",
		"run|systemctl --user try-restart gnome-keyring-daemon.service|restart with all components",
	}, changeRows(changes)[1:restart+1])
}

// The dry run lists the masks' changes, in Install's order (ADR 0027). An
// older takeover's drop-in goes, and uninstall brings the stock units back.
func TestPlanRelayedTakeoverFileChanges(t *testing.T) {
	files := tempTakeoverFiles(t)
	mockLookPath(t, defaultLookPath)
	mockSession(t, 4242)
	mockExePath(t, "/usr/bin/gnome-keyring-daemon")

	mask, dropIn, shadow := files.mask.file.String(), files.dropIn.file.String(), files.shadow.file.String()
	serviceMask, socketMask := files.serviceMask.file.String(), files.socketMask.file.String()
	applySteps(t, []step{files.dropIn.writeStep("x")})
	changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal)})
	require.NoError(t, err)
	sigterm := changeIndex(changes, changeSignal, "pid 4242")
	require.Positive(t, sigterm, "missing sigterm in plan: %v", changes)
	assert.Equal(t, []string{
		"write|" + mask + "|mask D-Bus activation of org.freedesktop.secrets",
		"run|" + reloadConfigCommand + "|reread the D-Bus activation files",
		"remove|" + dropIn + "|gnome-keyring demotion drop-in",
		"write|" + serviceMask + "|mask the session gnome-keyring (the backend takes its place)",
		"write|" + socketMask + "|mask the session gnome-keyring (the backend takes its place)",
		"write|" + shadow + "|hide the gnome-keyring secrets autostart kicker (Hidden=true)",
		"run|systemctl --user daemon-reload|",
		"run|systemctl --user stop gnome-keyring-daemon.socket|the dispatcher takes its control socket",
		"run|systemctl --user stop gnome-keyring-daemon.service|the backend takes its place",
		"signal|SIGTERM -> pid 4242 (gnome-keyring)|current owner of org.freedesktop.secrets",
	}, changeRows(changes)[1:sigterm+1])
	relay := changeIndex(changes, changeWrite, string(keyringControlSocketUnit))
	require.Positive(t, relay)
	assert.Equal(t, "relay %t/keyring/control to the backend", changes[relay].Note)

	require.NoError(t, files.dropIn.file.Remove())
	files.placeRelayed(t)
	changes, err = Plan(t.Context(), Options{Mode: new(ModeRemote)})
	require.NoError(t, err)
	start := changeIndex(changes, changeRun, opStart.commandFor(gkServiceUnit))
	require.Positive(t, start, "missing start in plan: %v", changes)
	assert.Equal(t, []string{
		"remove|" + mask + "|D-Bus activation mask",
		"run|" + reloadConfigCommand + "|reread the D-Bus activation files",
		"remove|" + serviceMask + "|mask of gnome-keyring-daemon.service",
		"remove|" + socketMask + "|mask of gnome-keyring-daemon.socket",
		"remove|" + shadow + "|gnome-keyring autostart shadow",
		"run|systemctl --user daemon-reload|",
		"run|systemctl --user start gnome-keyring-daemon.socket|the session gnome-keyring is back",
		"run|systemctl --user start gnome-keyring-daemon.service|",
	}, changeRows(changes)[1:start+1])
}

func TestInstallStopsDisplacedOwner(t *testing.T) {
	tests := []struct {
		name           string
		exe            procutil.Path
		wantSignal     bool
		wantTerminated []procutil.PID
	}{
		{"takeover stops the displaced provider", "/usr/bin/gopass-secret", true, []procutil.PID{4242}},
		{"reinstall leaves the dispatcher running", "/usr/bin/secrets-dispatcher", false, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tempTakeoverFiles(t)
			mockLookPath(t, defaultLookPath)
			mockUnits(t)
			bus := mockSession(t, 4242)
			mockExePath(t, tc.exe)

			changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal)})
			require.NoError(t, err)
			if tc.wantSignal {
				assert.GreaterOrEqual(t, changeIndex(changes, changeSignal, "pid 4242"), 0)
			} else {
				assert.Equal(t, -1, changeIndex(changes, changeSignal, ""))
			}

			require.NoError(t, Install(t.Context(), Options{Mode: new(ModeLocal)}))
			assert.Equal(t, tc.wantTerminated, bus.terminated)
		})
	}
}
