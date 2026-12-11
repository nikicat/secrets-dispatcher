package service

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

func TestModeUnmarshalText(t *testing.T) {
	var m Mode
	require.NoError(t, m.UnmarshalText([]byte("full")))
	assert.Equal(t, ModeFull, m)
	assert.EqualError(t, m.UnmarshalText([]byte("bogus")), `mode must be local, remote or full, got "bogus"`)
	require.NoError(t, m.UnmarshalText(nil))
	assert.Empty(t, m, "an empty text is unset")
}

func TestModeTopology(t *testing.T) {
	mockSession(t, 0)
	gopass := newTakeover(new(BackendGopass), Provider{})

	for _, tc := range []struct {
		mode Mode
		want topology
	}{
		{ModeRemote, remote{}},
		{ModeLocal, gopass},
		{ModeFull, full{gopass}},
	} {
		got, err := tc.mode.topology(t.Context(), nil)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.mode)
	}

	_, err := Mode("bogus").topology(t.Context(), nil)
	assert.ErrorContains(t, err, `mode must be local, remote or full, got "bogus"`)
}

func TestEveryModeHasTopology(t *testing.T) {
	mockSession(t, 0)
	for _, m := range Modes.Values() {
		got, err := m.topology(t.Context(), nil)
		require.NoError(t, err, m)
		assert.NotNil(t, got, m)
	}
}

func TestTopologyServe(t *testing.T) {
	rd := config.RuntimeDir("/run/user/1000/secrets-dispatcher")
	session := config.BusConfig{Bus: config.SessionBus{}}
	sessionUp := config.UpstreamConfig{Bus: config.SessionBus{}}
	private := config.UpstreamConfig{Bus: config.Socket{Path: rd.BackendBusSocket()}}
	clients := config.BusConfig{Bus: config.Sockets{Dir: rd.ClientSockets()}}
	tk := newTakeover(nil, Provider{})

	for _, tc := range []struct {
		name     string
		topology topology
		want     config.TopologyConfig
	}{
		{"remote", remote{}, config.TopologyConfig{Upstream: sessionUp, Downstream: []config.BusConfig{clients}}},
		{"local", tk, config.TopologyConfig{Upstream: private, Downstream: []config.BusConfig{session}}},
		{"full", full{tk}, config.TopologyConfig{Upstream: private, Downstream: []config.BusConfig{session, clients}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.topology.serve(rd))
		})
	}
}

func TestTopologyUnits(t *testing.T) {
	mockLookPath(t, defaultLookPath)
	tk := newTakeover(nil, Provider{})
	gk := newTakeover(new(BackendGnomeKeyring), Provider{})
	relayed := []systemd.Unit{busSocketUnit, keyringControlSocketUnit, keyringPkcs11SocketUnit}

	for _, tc := range []struct {
		name           string
		topology       topology
		wantUnits      []systemd.Unit
		wantSockets    []systemd.Unit
		wantProxyStart unitOp
	}{
		{"remote", remote{}, []systemd.Unit{proxyServiceUnit}, nil, opStart},
		{"local", tk, gopassTakeoverUnits, []systemd.Unit{busSocketUnit}, opStart},
		{"full", full{tk}, gopassTakeoverUnits, []systemd.Unit{busSocketUnit}, opStart},
		{"local gnome-keyring", gk, allUnitNames, relayed, opRestart},
		{"full gnome-keyring", full{gk}, allUnitNames, relayed, opRestart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			units, err := tc.topology.units(systemd.NewCommand("/usr/bin/secrets-dispatcher", "serve"))
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.wantUnits, slices.Collect(maps.Keys(units)))
			assert.Equal(t, tc.wantSockets, tc.topology.sockets())
			assert.Equal(t, tc.wantProxyStart, tc.topology.proxyStart())
		})
	}
}

func TestNewTakeoverBackend(t *testing.T) {
	gk := ownedBy("/usr/bin/gnome-keyring-daemon")
	none := Provider{}

	assert.Equal(t, BackendGopass, newTakeover(nil, none).backend)
	assert.Equal(t, BackendGnomeKeyring, newTakeover(nil, gk).backend)
	assert.Equal(t, BackendGopass, newTakeover(new(BackendGopass), gk).backend)
	opt := Backend{backendCommand("/opt/b")}
	assert.Equal(t, opt, newTakeover(&opt, none).backend)
}

func TestStatusStateInstallation(t *testing.T) {
	installed := func(units ...systemd.Unit) statusState { return statusState{installed: units} }
	none := statusState{}
	assert.Equal(t, uninstalled{none}, none.installation())
	remoteState := installed(proxyServiceUnit)
	assert.Equal(t, remoteInstall{unitsInstalled{remoteState}}, remoteState.installation())
	all := installed(allUnitNames...)
	assert.Equal(t, takeoverInstall{unitsInstalled{all}}, all.installation())
	socket := installed(busSocketUnit)
	assert.Equal(t, takeoverInstall{unitsInstalled{socket}}, socket.installation())
}

func TestUninstalledProblems(t *testing.T) {
	files := tempTakeoverFiles(t)
	assert.Empty(t, uninstalled{}.problems())
	assert.Equal(t, []string{
		"leftover D-Bus activation mask but no units installed — run `secrets-dispatcher service uninstall` to restore",
		"leftover gnome-keyring autostart shadow but no units installed — run `secrets-dispatcher service uninstall` to restore",
	}, uninstalled{statusState{placed: []takeoverFile{files.activationMask, files.shadow}}}.problems())
}

func TestRemoteProblems(t *testing.T) {
	files := tempTakeoverFiles(t)
	healthy := statusState{
		provider:  ownedBy("/usr/bin/gnome-keyring-daemon"),
		installed: []systemd.Unit{proxyServiceUnit},
		states:    reportedStates{proxyServiceUnit: "active"},
	}
	assert.Empty(t, remoteInstall{unitsInstalled{healthy}}.problems())

	assert.Equal(t, []string{
		"remote topology installed but local takeover state present (mask/demotion) — run `secrets-dispatcher service uninstall`, then reinstall",
		string(proxyServiceUnit) + " is missing while other units are installed — reinstall or uninstall",
		"org.freedesktop.secrets has no owner — no Secret Service provider is running upstream, so secret lookups will hang",
	}, remoteInstall{unitsInstalled{statusState{
		provider:  Provider{},
		placed:    []takeoverFile{files.activationMask},
		installed: []systemd.Unit{backendServiceUnit},
		states:    reportedStates{backendServiceUnit: "active"},
	}}}.problems())

	assert.Equal(t, []string{
		string(proxyServiceUnit) + " is failed",
		"org.freedesktop.secrets has no owner — no Secret Service provider is running upstream, so secret lookups will hang",
	}, remoteInstall{unitsInstalled{statusState{
		provider:  Provider{},
		installed: []systemd.Unit{proxyServiceUnit},
		states:    reportedStates{proxyServiceUnit: "failed"},
	}}}.problems())
}

func TestTakeoverProblems(t *testing.T) {
	takeoverUnits := []systemd.Unit{busSocketUnit, backendServiceUnit, proxyServiceUnit}
	healthy := statusState{
		provider:         ownedBy("/usr/bin/secrets-dispatcher"),
		activationMasked: true,
		keyring:          noKeyringTakeover{},
		installed:        takeoverUnits,
		states:           reportedStates{busSocketUnit: "active", backendServiceUnit: "active", proxyServiceUnit: "active"},
	}
	assert.Empty(t, takeoverInstall{unitsInstalled{healthy}}.problems())

	owner := ownedBy("/usr/bin/gnome-keyring-daemon")
	assert.Equal(t, []string{
		"installed for takeover but NOT in front — the owner is " + owner.String() + " (re-grab? try `systemctl --user restart " + string(proxyServiceUnit) + "`)",
		"D-Bus activation of org.freedesktop.secrets is not masked — the stock provider can be activated back in front",
		"gnome-keyring takeover is inconsistent (drop-in: true, service mask: false, socket mask: false, autostart shadow: false) — reinstall or uninstall to converge",
		string(busSocketUnit) + " is failed",
		string(proxyServiceUnit) + " is inactive",
	}, takeoverInstall{unitsInstalled{statusState{
		provider:  owner,
		keyring:   mixedKeyringTakeover{keyringPlacement{dropIn: true}},
		installed: takeoverUnits,
		states:    reportedStates{busSocketUnit: "failed", backendServiceUnit: "active", proxyServiceUnit: "inactive"},
	}}}.problems())

	unreachable := healthy
	unreachable.states = unreachableManager{errors.New("no bus")}
	assert.Equal(t, []string{"no bus"}, takeoverInstall{unitsInstalled{unreachable}}.problems(),
		"an unreachable manager is one problem, not one per unit")
}

// Returns the lines of each unit file that start with prefix, in file order.
func unitLines(units unitFiles, prefix string) map[systemd.Unit][]string {
	lines := map[systemd.Unit][]string{}
	for u, file := range units {
		for line := range strings.Lines(file.content) {
			if strings.HasPrefix(line, prefix) {
				lines[u] = append(lines[u], strings.TrimSuffix(line, "\n"))
			}
		}
	}
	return lines
}

func TestTopologyUnitsExecStart(t *testing.T) {
	mockLookPath(t, defaultLookPath)
	execStart := systemd.NewCommand("/usr/bin/secrets-dispatcher", "serve", "--config", "/home/u/.config/secrets-dispatcher/config.yaml")
	want := "ExecStart=/usr/bin/secrets-dispatcher serve --config /home/u/.config/secrets-dispatcher/config.yaml"

	units, err := remote{}.units(execStart)
	require.NoError(t, err)
	assert.Equal(t, map[systemd.Unit][]string{proxyServiceUnit: {want}}, unitLines(units, "ExecStart="))

	units, err = newTakeover(new(BackendGnomeKeyring), Provider{}).units(execStart)
	require.NoError(t, err)
	assert.Equal(t, map[systemd.Unit][]string{
		busServiceUnit:     {"ExecStart=/usr/bin/dbus-daemon --session --nofork --nopidfile --address=systemd:"},
		backendServiceUnit: {"ExecStart=/usr/bin/gnome-keyring-daemon --foreground --components=secrets,pkcs11 --control-directory=%t/secrets-dispatcher/keyring"},
		proxyServiceUnit:   {want},
	}, unitLines(units, "ExecStart="))
}

func TestTopologyUnitsBackendEnvironment(t *testing.T) {
	mockLookPath(t, defaultLookPath)
	busEnv := map[systemd.Unit][]string{backendServiceUnit: {"Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/secrets-dispatcher/backend-bus.sock"}}

	for _, tc := range []struct {
		backend Backend
		want    map[systemd.Unit][]string
	}{
		{BackendGopass, map[systemd.Unit][]string{}},
		{BackendGnomeKeyring, busEnv},
		{Backend{backendCommand("/custom/backend")}, busEnv},
	} {
		t.Run(tc.backend.String(), func(t *testing.T) {
			units, err := newTakeover(&tc.backend, Provider{}).units(systemd.NewCommand("/usr/bin/secrets-dispatcher", "serve"))
			require.NoError(t, err)
			assert.Equal(t, tc.want, unitLines(units, "Environment="), "Environment= lines of each unit")
		})
	}
}

func TestTopologyUnitsQuoteSpacedPaths(t *testing.T) {
	mockLookPath(t, func(name string) (string, error) { return "/opt/my tools/" + name, nil })
	execStart := systemd.NewCommand("/opt/my tools/secrets-dispatcher", "serve", "--config", "/home/u/my config.yaml")

	units, err := newTakeover(new(BackendGopass), Provider{}).units(execStart)
	require.NoError(t, err)
	assert.Equal(t, map[systemd.Unit][]string{
		busServiceUnit:     {`ExecStart="/opt/my tools/dbus-daemon" --session --nofork --nopidfile --address=systemd:`},
		backendServiceUnit: {`ExecStart="/opt/my tools/gopass-secret" service --bus-address unix:path=%t/secrets-dispatcher/backend-bus.sock`},
		proxyServiceUnit:   {`ExecStart="/opt/my tools/secrets-dispatcher" serve --config "/home/u/my config.yaml"`},
	}, unitLines(units, "ExecStart="))
}
