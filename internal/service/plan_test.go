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

// A change that a plan must hold, by its op and a part of its target.
type wantChange struct {
	op     changeOp
	target string
}

// Fails the test unless each of want is in changes, after the one before it.
func requireInOrder(t *testing.T, changes []Change, want []wantChange) {
	t.Helper()
	prev := -1
	for _, w := range want {
		i := changeIndex(changes, w.op, w.target)
		require.GreaterOrEqual(t, i, 0, "missing %s of %s in plan: %v", w.op, w.target, changes)
		require.Greater(t, i, prev, "%s of %s is out of order in plan: %v", w.op, w.target, changes)
		prev = i
	}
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

	onGnomeKeyring(t)

	changes, err := Plan(t.Context(), Options{Mode: new(ModeLocal), Start: true})
	require.NoError(t, err)

	requireInOrder(t, changes, []wantChange{
		{changeWrite, "config.yaml"},
		{changeWrite, dbusServiceFile},
		{changeWrite, string(gkServiceUnit)},
		{changeWrite, string(gkSocketUnit)},
		{changeWrite, gkAutostartName},
		{changeRun, opStop.commandFor(gkSocketUnit)},
		{changeSignal, "pid 4242"},
		{changeWrite, string(keyringControlSocketUnit)},
		{changeWrite, string(proxyServiceUnit)},
		{changeRun, opStart.commandFor(keyringControlSocketUnit)},
		{changeRun, opRestart.commandFor(proxyServiceUnit)},
	})
	assert.Equal(t, -1, changeIndex(changes, changeWrite, gkDropInName), "no demotion")

	// A plan must not touch the filesystem.
	entries, err := os.ReadDir(tmpDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "Plan created files")
}

func TestPlanSurfacesResolvedBackend(t *testing.T) {
	tempXDG(t)

	onGnomeKeyring(t)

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
	files.placeDemoted(t)

	changes, err := Plan(t.Context(), Options{Mode: new(ModeRemote)})
	require.NoError(t, err)

	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, dbusServiceFile), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, gkDropInName), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRemove, gkAutostartName), 0)
	assert.GreaterOrEqual(t, changeIndex(changes, changeRun, opTryRestart.commandFor(gkServiceUnit)), 0)

	// Reading state must not modify it.
	assert.True(t, files.activationMask.file.Exists())
}

func TestPlannedWritesLandOnDisk(t *testing.T) {
	tempXDG(t)

	onGnomeKeyring(t)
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
	onGnomeKeyring(t)

	mask, dropIn, shadow := files.activationMask.file.String(), files.dropIn.file.String(), files.shadow.file.String()
	maskBackup, shadowBackup := files.activationMask.backup().String(), files.shadow.backup().String()
	require.NoError(t, files.activationMask.file.Write("foreign"))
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
	files.placeDemoted(t)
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
// older takeover's drop-in goes, and leaving the takeover (a remote install
// here) brings the stock units back.
func TestPlanRelayedTakeoverFileChanges(t *testing.T) {
	files := tempTakeoverFiles(t)
	onGnomeKeyring(t)

	mask, dropIn, shadow := files.activationMask.file.String(), files.dropIn.file.String(), files.shadow.file.String()
	serviceMask, socketMask := files.masks.service.file.String(), files.masks.socket.file.String()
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
		"remove|" + shadow + "|gnome-keyring autostart shadow",
		"remove|" + serviceMask + "|mask of gnome-keyring-daemon.service",
		"remove|" + socketMask + "|mask of gnome-keyring-daemon.socket",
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
