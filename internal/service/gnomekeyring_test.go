package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/keyringrelay"
)

type gkFixture struct {
	files takeoverFiles
	units *fakeUnits
	host  host
}

func newGKFixture(t *testing.T) gkFixture {
	t.Helper()
	files := tempTakeoverFiles(t)
	units := &fakeUnits{}
	return gkFixture{
		files: files,
		units: units,
		host:  host{units: units},
	}
}

// Makes the demotion's changes, and fails the test when one fails.
func (f gkFixture) demote(t *testing.T) {
	t.Helper()
	steps, err := f.files.demoteSteps()
	require.NoError(t, err)
	require.NoError(t, f.host.run(t.Context(), steps))
}

// Makes the changes that undo the demotion, and fails the test when one fails.
func (f gkFixture) restore(t *testing.T) {
	t.Helper()
	require.NoError(t, f.host.run(t.Context(), f.files.restoreKeyringSteps()))
}

func TestDemoteGnomeKeyringWritesDropInAndShadow(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)

	f.demote(t)

	dropInContent, err := f.files.dropIn.file.Read()
	require.NoError(t, err)
	assert.Contains(t, dropInContent, "ExecStart=\nExecStart=/usr/bin/gnome-keyring-daemon --foreground --components=pkcs11 --control-directory=%t/keyring")
	assert.Contains(t, dropInContent, "Managed by secrets-dispatcher")

	shadowContent, err := f.files.shadow.file.Read()
	require.NoError(t, err)
	assert.Contains(t, shadowContent, "Hidden=true")
	assert.Contains(t, shadowContent, "Managed by secrets-dispatcher")

	assert.Equal(t, []unitCall{{opReload, ""}, {opTryRestart, gkServiceUnit}}, f.units.calls)
}

func TestGnomeKeyringManagedComment(t *testing.T) {
	assert.Equal(t, "# Managed by secrets-dispatcher; removed by `secrets-dispatcher service uninstall`.\n", gkManagedComment,
		"an installed autostart shadow is recognised by its content")
}

func TestDemoteGnomeKeyringBacksUpUserAutostart(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)

	// The user has their own autostart override — it must survive a
	// demote/restore round trip exactly.
	userContent := "[Desktop Entry]\nType=Application\nExec=my-custom-thing\n"
	shadow := f.files.shadow
	require.NoError(t, shadow.file.Write(userContent))

	f.demote(t)

	assert.Equal(t, userContent, readFile(t, shadow.backup()))

	f.restore(t)

	assert.Equal(t, userContent, readFile(t, shadow.file))
	assert.False(t, shadow.backup().Exists())
}

func TestRestoreGnomeKeyringRemovesOnlyOurFiles(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)

	f.demote(t)
	f.restore(t)

	assert.False(t, f.files.dropIn.file.Exists())
	assert.False(t, f.files.shadow.file.Exists())
	// The empty drop-in dir is cleaned up too.
	assert.NoDirExists(t, f.files.dropIn.file.Dir().String())
}

func TestRestoreGnomeKeyringNoopWhenNeverDemoted(t *testing.T) {
	f := newGKFixture(t)

	f.restore(t)

	// Nothing was ours to remove — no unit manager churn either.
	assert.Empty(t, f.units.calls)
}

func TestRestoreGnomeKeyringLeavesForeignShadowAlone(t *testing.T) {
	f := newGKFixture(t)

	foreign := "[Desktop Entry]\nType=Application\nHidden=true\n"
	require.NoError(t, f.files.shadow.file.Write(foreign))

	f.restore(t)

	assert.Equal(t, foreign, readFile(t, f.files.shadow.file), "a user-authored shadow must not be touched")
	assert.Empty(t, f.units.calls)
}

// Makes the changes that put k in place, and fails the test when one fails.
func (f gkFixture) enter(t *testing.T, k sessionKeyring) {
	t.Helper()
	steps, err := k.enterSteps(f.files)
	require.NoError(t, err)
	require.NoError(t, f.host.run(t.Context(), steps))
}

func TestRelayedKeyringMasksAndStopsStockUnits(t *testing.T) {
	f := newGKFixture(t)

	f.enter(t, keyringRelayed{})

	assert.Empty(t, readFile(t, f.files.masks.service.file))
	assert.Empty(t, readFile(t, f.files.masks.socket.file))
	assert.True(t, f.files.shadow.present())
	assert.Equal(t, []unitCall{{opReload, ""}, {opStop, gkSocketUnit}, {opStop, gkServiceUnit}}, f.units.calls)
}

func TestRelayedKeyringReplacesDemotion(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)
	f.demote(t)

	f.enter(t, keyringRelayed{})

	assert.False(t, f.files.dropIn.present())
	assert.True(t, f.files.masks.service.present())
}

func TestRestoreRelayedKeyringStartsStockUnits(t *testing.T) {
	f := newGKFixture(t)
	f.enter(t, keyringRelayed{})
	f.units.calls = nil

	f.restore(t)

	f.files.assertAbsent(t)
	assert.Equal(t, []unitCall{{opReload, ""}, {opStart, gkSocketUnit}, {opStart, gkServiceUnit}}, f.units.calls)
}

// A user's own unit file for gnome-keyring survives the relay and its restore.
func TestRelayedKeyringKeepsUserUnitOverride(t *testing.T) {
	f := newGKFixture(t)
	userUnit := "[Service]\nExecStart=/opt/my-keyring\n"
	require.NoError(t, f.files.masks.service.file.Write(userUnit))

	f.enter(t, keyringRelayed{})
	assert.Empty(t, readFile(t, f.files.masks.service.file))
	f.restore(t)

	assert.Equal(t, userUnit, readFile(t, f.files.masks.service.file))
}

// Another backend over gnome-keyring takes the masks of a gnome-keyring backend
// away, so the session daemon runs again.
func TestDemotedKeyringUnmasks(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)
	f.enter(t, keyringRelayed{})

	f.enter(t, keyringDemoted{})

	assert.False(t, f.files.masks.service.file.Exists())
	assert.False(t, f.files.masks.socket.file.Exists())
	assert.True(t, f.files.dropIn.present())
}

func TestUntouchedKeyringChangesNothingWithoutMasks(t *testing.T) {
	f := newGKFixture(t)
	mockLookPath(t, defaultLookPath)
	f.demote(t)

	steps, err := keyringUntouched{}.enterSteps(f.files)
	require.NoError(t, err)

	assert.Empty(t, steps, "an unrelated reinstall keeps the demotion")
}

// The relay knows the name that each socket unit gives its listener.
func TestRelayKnowsRelayedSocketNames(t *testing.T) {
	for _, s := range relayedSockets {
		_, rest, ok := strings.Cut(s.unitFile().content, "\nFileDescriptorName=")
		require.True(t, ok, s.unit)
		name, _, _ := strings.Cut(rest, "\n")
		_, err := keyringrelay.SocketNamed(name)
		assert.NoError(t, err, s.unit)
	}
}
