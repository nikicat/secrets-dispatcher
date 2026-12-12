package proxy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// Stands in for a prompter on the front bus, such as gnome-shell's or
// gcr-prompter, recording the calls that the bridge forwards to it.
type mockShellPrompter struct {
	conn    *dbus.Conn
	begin   chan promptCall
	perform chan promptCall
	stop    chan promptCall
	// Runs beside BeginPrompting's reply, as gcr's prompters send PromptReady,
	// when set.
	afterBegin func(*mockShellPrompter, promptCall)
}

// Returns gnome-shell's prompter, exported and owning SystemPrompter on the bus
// at frontAddr until the test ends.
func startMockShellPrompter(t *testing.T, frontAddr string) *mockShellPrompter {
	t.Helper()
	return startMockPrompter(t, frontAddr, dbus.NameFlagDoNotQueue)
}

// Returns a prompter, exported and claiming SystemPrompter on the bus at
// frontAddr with the given flags. gnome-shell allows replacement; gcr-prompter
// replaces.
func startMockPrompter(t *testing.T, frontAddr string, flags dbus.RequestNameFlags) *mockShellPrompter {
	t.Helper()
	return startMockPrompterWith(t, frontAddr, flags, nil)
}

// Works as startMockPrompter does, with a prompter that runs the given hook
// once BeginPrompting replies.
func startMockPrompterWith(t *testing.T, frontAddr string, flags dbus.RequestNameFlags, afterBegin func(*mockShellPrompter, promptCall)) *mockShellPrompter {
	t.Helper()
	conn, err := dbus.Connect(frontAddr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	shell := &mockShellPrompter{
		conn:       conn,
		begin:      make(chan promptCall, 1),
		perform:    make(chan promptCall, 1),
		stop:       make(chan promptCall, 1),
		afterBegin: afterBegin,
	}
	require.NoError(t, conn.Export(shell, systemPrompterPath, string(prompterInterface)))
	reply, err := conn.RequestName(systemPrompterName, flags|dbus.NameFlagDoNotQueue)
	require.NoError(t, err)
	require.Equal(t, dbus.RequestNameReplyPrimaryOwner, reply)
	return shell
}

type promptCall struct {
	callback dbus.ObjectPath
	// The connection that made the call: the bridge's front connection.
	sender sender.UniqueName
}

func (m *mockShellPrompter) BeginPrompting(msg dbus.Message, callback dbus.ObjectPath) *dbus.Error {
	call := promptCall{callback, senderOf(msg)}
	m.begin <- call
	if m.afterBegin != nil {
		go m.afterBegin(m, call)
	}
	return nil
}

func (m *mockShellPrompter) PerformPrompt(msg dbus.Message, callback dbus.ObjectPath, promptType string, properties map[string]dbus.Variant, exchange string) *dbus.Error {
	m.perform <- promptCall{callback, senderOf(msg)}
	return nil
}

func (m *mockShellPrompter) StopPrompting(msg dbus.Message, callback dbus.ObjectPath) *dbus.Error {
	m.stop <- promptCall{callback, senderOf(msg)}
	return nil
}

// Calls the given method of the callback that the given call names, as a
// prompter answers the bridge.
func (m *mockShellPrompter) callBack(t *testing.T, to promptCall, method promptMethod, args ...any) {
	t.Helper()
	require.NoError(t, m.callBackErr(to, method, args...))
}

// Works as callBack does, off the test's goroutine, and gives up after
// testutil.BusWait.
func (m *mockShellPrompter) callBackErr(to promptCall, method promptMethod, args ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), testutil.BusWait)
	defer cancel()
	obj := m.conn.Object(string(to.sender), to.callback)
	return obj.CallWithContext(ctx, method.qualified(), 0, args...).Err
}

// Calls back PromptReady with an empty reply once BeginPrompting reaches the
// prompter, as gcr's prompters do, and waits for it to reach gnome-keyring.
func (m *mockShellPrompter) readyAfterBegin(t *testing.T, keyring *keyringEnv) promptCall {
	t.Helper()
	begin := recvCall(t, m.begin, "BeginPrompting")
	m.callBack(t, begin, promptReady, "", map[string]dbus.Variant{}, "")
	recvReply(t, keyring.cb.ready)
	return begin
}

// Fails the test when the prompter got any call.
func (m *mockShellPrompter) assertUntouched(t *testing.T) {
	t.Helper()
	testutil.NoRecv(t, m.begin, "BeginPrompting reached the wrong prompter")
	testutil.NoRecv(t, m.perform, "PerformPrompt reached the wrong prompter")
	testutil.NoRecv(t, m.stop, "StopPrompting reached the wrong prompter")
}

// Stands in for the backend gnome-keyring's callback object, recording the
// PromptReady and PromptDone calls that the bridge forwards back.
type mockKeyringCallback struct {
	ready chan string
	done  chan struct{}
}

func (m *mockKeyringCallback) PromptReady(msg dbus.Message, reply string, properties map[string]dbus.Variant, exchange string) *dbus.Error {
	m.ready <- reply
	return nil
}

func (m *mockKeyringCallback) PromptDone(msg dbus.Message) *dbus.Error {
	m.done <- struct{}{}
	return nil
}

// The proxy between a front and a backend bus, and the backend gnome-keyring
// that prompts through its bridge.
type keyringEnv struct {
	backendAddr string
	proxy       *Proxy
	conn        *dbus.Conn
	cb          *mockKeyringCallback
	prompter    dbus.BusObject
}

// The callback path of the keyring's prompt.
const callbackPath = dbus.ObjectPath("/org/gnome/keyring/Prompt/p1")

// Returns a proxy that serves the session bus at frontAddr from a new backend
// bus, and gnome-keyring on that backend bus.
func startKeyringEnv(t *testing.T, frontAddr string) *keyringEnv {
	t.Helper()
	backendAddr := testutil.StartDBusDaemon(t)
	p := startSessionBusTestProxy(t, frontAddr, backendAddr)
	require.NotNil(t, p.conn.prompter, "bridge should claim the prompter name on the backend bus")

	conn, err := dbus.Connect(backendAddr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	cb := &mockKeyringCallback{ready: make(chan string, 2), done: make(chan struct{}, 2)}
	require.NoError(t, conn.Export(cb, callbackPath, string(prompterCallbackInterface)))
	return &keyringEnv{
		backendAddr: backendAddr,
		proxy:       p,
		conn:        conn,
		cb:          cb,
		prompter:    conn.Object(systemPrompterName, dbus.ObjectPath(systemPrompterPath)),
	}
}

// Calls the bridge's prompter as gnome-keyring does.
func (k *keyringEnv) call(method promptMethod, args ...any) error {
	return k.prompter.Call(method.qualified(), 0, args...).Err
}

func (k *keyringEnv) begin() error { return k.call(beginPrompting, callbackPath) }

func (k *keyringEnv) perform(exchange string) error {
	return k.call(performPrompt, callbackPath, "password", map[string]dbus.Variant{}, exchange)
}

func (k *keyringEnv) stop() error { return k.call(stopPrompting, callbackPath) }

// Waits until the bridge holds no prompt.
func (k *keyringEnv) waitPromptsEnded(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, open := k.proxy.conn.prompter.prompts.find(callbackPath)
		return !open
	}, testutil.BusWait, 10*time.Millisecond, "the prompt did not end")
}

// Checks that the bridge, holding SystemPrompter on the backend bus, carries the
// unlock prompt to gnome-shell's prompter on the session bus (ADR 0009) in both
// directions: Begin/Perform/StopPrompting to it and PromptReady/PromptDone back.
func TestPrompterBridge(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	assert.Equal(t, callbackPath, begin.callback)

	// PromptReady comes back on the callback the bridge exported on the front
	// bus, addressed to the sender of BeginPrompting.
	shell.callBack(t, begin, promptReady, "", map[string]dbus.Variant{}, "exchange-a")
	assert.Equal(t, "", recvReply(t, keyring.cb.ready), "empty ready reply must reach the keyring callback")

	require.NoError(t, keyring.perform("exchange-b"))
	assert.Equal(t, callbackPath, recvCall(t, shell.perform, "PerformPrompt").callback)

	shell.callBack(t, begin, promptReady, "yes", map[string]dbus.Variant{}, "exchange-c")
	assert.Equal(t, "yes", recvReply(t, keyring.cb.ready))

	// A second round, which the user cancels.
	require.NoError(t, keyring.perform("exchange-d"))
	recvCall(t, shell.perform, "the second PerformPrompt")
	shell.callBack(t, begin, promptDone)
	testutil.Recv(t, keyring.cb.done, testutil.BusWait, "PromptDone was not forwarded to the keyring callback")
	keyring.waitPromptsEnded(t)

	// The PromptDone ended the prompt, so a Stop has nothing left to stop.
	require.NoError(t, keyring.stop())
	testutil.NoRecv(t, shell.stop, "StopPrompting reached the prompter after PromptDone")
}

// gnome-keyring closes a prompt whose dialog is up, as gcr's client does with
// a PerformPrompt pending: the StopPrompting reaches the prompter.
func TestPrompterBridgeStopsPromptInPrompterTurn(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	shell.readyAfterBegin(t, keyring)
	require.NoError(t, keyring.perform("exchange"))
	recvCall(t, shell.perform, "PerformPrompt")
	require.NoError(t, keyring.stop())
	recvCall(t, shell.stop, "StopPrompting in the prompter's turn")
	keyring.waitPromptsEnded(t)
}

// gnome-keyring closes a prompt before any prompter called back: the
// StopPrompting goes to whoever owns the prompter's name.
func TestPrompterBridgeStopsPromptBeforeFirstCallback(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	require.NoError(t, keyring.stop())
	assert.Equal(t, begin, recvCall(t, shell.stop, "StopPrompting before the first callback"))
	keyring.waitPromptsEnded(t)
}

// Once a prompter called back, the prompt refuses a callback from any other,
// and goes on with the first.
func TestPrompterBridgeRefusesCallbackFromOtherPrompter(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockPrompter(t, frontAddr, dbus.NameFlagAllowReplacement)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := shell.readyAfterBegin(t, keyring)
	gcr := startMockPrompter(t, frontAddr, dbus.NameFlagReplaceExisting)
	err := gcr.callBackErr(begin, promptReady, "no", map[string]dbus.Variant{}, "")
	assert.True(t, dbustypes.AccessDenied.Is(err), "a callback from another prompter: %v", err)
	err = gcr.callBackErr(begin, promptDone)
	assert.True(t, dbustypes.AccessDenied.Is(err), "a PromptDone from another prompter: %v", err)

	require.NoError(t, keyring.perform("exchange"))
	recvCall(t, shell.perform, "PerformPrompt at the pinned prompter")
	gcr.assertUntouched(t)
}

// Only the gnome-keyring that began a prompt may go on with it.
func TestPrompterBridgeRefusesCallFromOtherKeyring(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	shell.readyAfterBegin(t, keyring)
	other, err := dbus.Connect(keyring.backendAddr)
	require.NoError(t, err)
	t.Cleanup(func() { other.Close() })
	impostor := &keyringEnv{prompter: other.Object(systemPrompterName, dbus.ObjectPath(systemPrompterPath))}

	err = impostor.perform("exchange")
	assert.True(t, dbustypes.AccessDenied.Is(err), "a PerformPrompt from another caller: %v", err)
	err = impostor.stop()
	assert.True(t, dbustypes.AccessDenied.Is(err), "a StopPrompting from another caller: %v", err)
	testutil.NoRecv(t, shell.perform, "PerformPrompt from another caller reached the prompter")
	testutil.NoRecv(t, shell.stop, "StopPrompting from another caller reached the prompter")
}

// gnome-keyring's calls reach the prompt that their callback path names.
func TestPrompterBridgeRefusesUnknownCallback(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	err := keyring.call(performPrompt, dbus.ObjectPath("/org/gnome/keyring/Prompt/none"), "password", map[string]dbus.Variant{}, "")
	assert.ErrorContains(t, err, "no prompt is open for this callback")
	assert.NoError(t, keyring.call(stopPrompting, dbus.ObjectPath("/org/gnome/keyring/Prompt/none")), "nothing to stop")
}

// How long a test gives a call that it expects to be held to reach the bridge.
const heldCallWait = 100 * time.Millisecond

// A PerformPrompt that comes before the prompter's first callback waits for
// gnome-keyring's turn, and then reaches the prompter.
func TestPrompterBridgeHoldsCallUntilItsTurn(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	performed := testutil.Go(func() error { return keyring.perform("exchange") })
	time.Sleep(heldCallWait)
	testutil.NoRecv(t, performed, "PerformPrompt was answered before its turn")
	testutil.NoRecv(t, shell.perform, "PerformPrompt reached the prompter before its turn")

	shell.callBack(t, begin, promptReady, "", map[string]dbus.Variant{}, "")
	recvReply(t, keyring.cb.ready)
	recvCall(t, shell.perform, "the held PerformPrompt")
	require.NoError(t, testutil.Recv(t, performed, testutil.BusWait, "the held PerformPrompt got no answer"))
}

// A call that waits for its turn when the prompt ends is told the prompt is
// over.
func TestPrompterBridgeAnswersHeldCallWhenPromptEnds(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := shell.readyAfterBegin(t, keyring)
	held := testutil.Go(func() error {
		return shell.callBackErr(begin, promptReady, "", map[string]dbus.Variant{}, "")
	})
	time.Sleep(heldCallWait)
	testutil.NoRecv(t, held, "PromptReady was answered in gnome-keyring's turn")
	testutil.NoRecv(t, keyring.cb.ready, "PromptReady reached gnome-keyring in its own turn")

	shell.callBack(t, begin, promptDone)
	testutil.Recv(t, keyring.cb.done, testutil.BusWait, "PromptDone was not forwarded to the keyring callback")
	err := testutil.Recv(t, held, testutil.BusWait, "the held PromptReady got no answer")
	assert.ErrorContains(t, err, "the prompt is over")
	keyring.waitPromptsEnded(t)
}

// Checks that the bridge claims SystemPrompter on the backend bus before
// gnome-shell registers its prompter, so the gcr-prompter fallback cannot win a
// relogin race, and forwards to gnome-shell once it is up (ADR 0009).
func TestPrompterBridgeClaimsBackendBeforePrompter(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)

	// The proxy connects with no front prompter yet, and owns the backend name
	// straight away, so the gcr-prompter fallback has no window to claim it.
	keyring := startKeyringEnv(t, frontAddr)
	assert.True(t, busDaemon{keyring.proxy.conn.h.backendConn}.nameHasOwner(systemPrompterName),
		"bridge must claim the backend name at startup, before a front prompter exists")

	// gnome-shell's prompter appears on the front bus, as after a relogin, and
	// the next prompt finds it without re-arming.
	shell := startMockShellPrompter(t, frontAddr)
	require.NoError(t, keyring.begin())
	recvCall(t, shell.begin, "BeginPrompting")
}

// A proxy that serves a forwarded bus reaches the backend on the user's session
// bus. The bridge must not claim the prompter's name there, or it blocks the
// prompter that the session bus activates for its own clients.
func TestPrompterBridgeLeavesSessionBusBackendAlone(t *testing.T) {
	forwardedAddr, sessionAddr := testutil.StartDBusDaemon(t), testutil.StartDBusDaemon(t)

	p := startTestProxy(t, forwardedAddr, sessionAddr)

	assert.False(t, busDaemon{p.conn.h.backendConn}.nameHasOwner(systemPrompterName),
		"bridge must not claim the prompter's name on the session bus")
}

// gcr-prompter can take the prompter's name from gnome-shell mid-prompt. The
// rest of the prompt must still reach gnome-shell, which drew the dialog: a
// StopPrompting that reached gcr-prompter would leave the dialog up.
func TestPrompterBridgePinsPromptAcrossTakeover(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockPrompter(t, frontAddr, dbus.NameFlagAllowReplacement)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	shell.callBack(t, begin, promptReady, "", map[string]dbus.Variant{}, "exchange")
	recvReply(t, keyring.cb.ready)

	gcr := startMockPrompter(t, frontAddr, dbus.NameFlagReplaceExisting)

	require.NoError(t, keyring.perform("exchange-2"))
	recvCall(t, shell.perform, "PerformPrompt at the pinned prompter")
	shell.callBack(t, begin, promptReady, "yes", map[string]dbus.Variant{}, "exchange-3")
	recvReply(t, keyring.cb.ready)
	require.NoError(t, keyring.stop())
	recvCall(t, shell.stop, "StopPrompting at the pinned prompter")
	gcr.assertUntouched(t)
}

// gcr-prompter can also take the name after gnome-shell took BeginPrompting
// and before it called back. gnome-shell's first callback pins the prompt to
// it all the same.
func TestPrompterBridgePinsFirstCallbackAcrossTakeover(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockPrompter(t, frontAddr, dbus.NameFlagAllowReplacement)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	gcr := startMockPrompter(t, frontAddr, dbus.NameFlagReplaceExisting)
	shell.callBack(t, begin, promptReady, "", map[string]dbus.Variant{}, "exchange")
	recvReply(t, keyring.cb.ready)

	require.NoError(t, keyring.perform("exchange-2"))
	recvCall(t, shell.perform, "PerformPrompt at the pinned prompter")
	require.NoError(t, keyring.stop())
	recvCall(t, shell.stop, "StopPrompting at the pinned prompter")
	gcr.assertUntouched(t)
}

// When the pinned prompter leaves mid-prompt, nobody else can end the prompt,
// so the bridge tells gnome-keyring it is done.
func TestPrompterBridgeEndsPromptWhenPrompterLeaves(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	shell.readyAfterBegin(t, keyring)
	require.NoError(t, shell.conn.Close())

	testutil.Recv(t, keyring.cb.done, testutil.BusWait, "no PromptDone after the prompter left")
	keyring.waitPromptsEnded(t)
}

// gnome-shell keeps serving its prompt after gcr-prompter took the name. When
// gnome-shell then leaves, the prompt ends for gnome-keyring, and gcr-prompter
// hears nothing of it.
func TestPrompterBridgeEndsPromptWhenShellLeavesAfterTakeover(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockPrompter(t, frontAddr, dbus.NameFlagAllowReplacement)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	shell.readyAfterBegin(t, keyring)
	gcr := startMockPrompter(t, frontAddr, dbus.NameFlagReplaceExisting)
	require.NoError(t, shell.conn.Close())

	testutil.Recv(t, keyring.cb.done, testutil.BusWait, "no PromptDone after gnome-shell left")
	keyring.waitPromptsEnded(t)
	gcr.assertUntouched(t)
}

// When gnome-keyring leaves mid-prompt, the bridge stops the prompt on the
// prompter, which would otherwise keep its dialog up.
func TestPrompterBridgeStopsPromptWhenKeyringLeaves(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := shell.readyAfterBegin(t, keyring)
	require.NoError(t, keyring.conn.Close())

	stop := recvCall(t, shell.stop, "StopPrompting after gnome-keyring left")
	assert.Equal(t, begin, stop)
	keyring.waitPromptsEnded(t)
}

// Closing the proxy stops each open prompt on its prompter.
func TestPrompterBridgeStopsPromptsOnClose(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	recvCall(t, shell.begin, "BeginPrompting")
	closed := testutil.Go(keyring.proxy.Close)

	recvCall(t, shell.stop, "StopPrompting when the proxy closed")
	require.NoError(t, testutil.Recv(t, closed, testutil.BusWait, "the proxy did not close"))
}

// With no prompter on the session bus and none to start, BeginPrompting fails
// rather than hangs.
func TestPrompterBridgeFailsBeginWithoutPrompter(t *testing.T) {
	keyring := startKeyringEnv(t, testutil.StartDBusDaemon(t))

	require.Error(t, keyring.begin())
	keyring.waitPromptsEnded(t)
}

// Off GNOME, nobody owns the prompter's name until the session bus starts
// gcr-prompter for it. BeginPrompting starts it and the prompt goes there.
func TestPrompterBridgeStartsActivatablePrompter(t *testing.T) {
	services := t.TempDir()
	self, err := os.Executable()
	require.NoError(t, err)
	service := fmt.Sprintf("[D-BUS Service]\nName=%s\nExec=/usr/bin/env %s=1 %s -test.run=^TestActivatedPrompterProcess$\n",
		systemPrompterName, activatedPrompterEnv, self)
	require.NoError(t, os.WriteFile(filepath.Join(services, systemPrompterName+".service"), []byte(service), 0o600))
	keyring := startKeyringEnv(t, testutil.StartActivatingDBusDaemon(t, services))

	require.NoError(t, keyring.begin())
	assert.Equal(t, activatedReply, recvReply(t, keyring.cb.ready), "the started prompter did not answer")
}

// Set in the environment of the prompter that a test bus starts.
const activatedPrompterEnv = "SECRETS_DISPATCHER_TEST_ACTIVATED_PROMPTER"

// What the started prompter answers BeginPrompting with.
const activatedReply = "activated"

// Serves as the prompter that the bus starts in
// TestPrompterBridgeStartsActivatablePrompter, until the bus goes away.
func TestActivatedPrompterProcess(t *testing.T) {
	if os.Getenv(activatedPrompterEnv) == "" {
		t.Skip("runs only as the prompter that a test bus starts")
	}
	prompter := startMockPrompterWith(t, os.Getenv("DBUS_STARTER_ADDRESS"), 0, func(m *mockShellPrompter, call promptCall) {
		// A failure shows as the PromptReady that never arrives.
		_ = m.callBackErr(call, promptReady, activatedReply, map[string]dbus.Variant{}, "")
	})
	select {
	case <-prompter.conn.Context().Done():
	case <-time.After(time.Minute):
	}
}

// The pinned prompter can leave after the bridge subscribed to its departure
// and before it checked that the prompter is still there. The bridge then
// hears of it twice, and ends the prompt for gnome-keyring once.
func TestPrompterBridgeEndsPromptWhenPrompterLeavesWhileWatched(t *testing.T) {
	frontAddr := testutil.StartDBusDaemon(t)
	shell := startMockShellPrompter(t, frontAddr)
	shellName := uniqueName(shell.conn)
	testutil.Swap(t, &peerConnected, func(peer busPeer) bool {
		if peer.name == shellName {
			// The watch follows gnome-shell's first callback, which waits for
			// its reply meanwhile.
			shell.conn.Close()
			for deadline := time.Now().Add(testutil.BusWait); busPeer.connected(peer) && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
		}
		return busPeer.connected(peer)
	})
	keyring := startKeyringEnv(t, frontAddr)

	require.NoError(t, keyring.begin())
	begin := recvCall(t, shell.begin, "BeginPrompting")
	// The ready fails on gnome-shell's side once it left.
	go func() { _ = shell.callBackErr(begin, promptReady, "", map[string]dbus.Variant{}, "") }()
	recvReply(t, keyring.cb.ready)
	testutil.Recv(t, keyring.cb.done, testutil.BusWait, "no PromptDone after the prompter left")
	keyring.waitPromptsEnded(t)
	testutil.NoRecv(t, keyring.cb.done, "a second PromptDone reached gnome-keyring")
}

func recvCall(t *testing.T, ch chan promptCall, what string) promptCall {
	t.Helper()
	return testutil.Recv(t, ch, testutil.BusWait, "waiting for %s to reach the shell prompter", what)
}

func recvReply(t *testing.T, ch chan string) string {
	t.Helper()
	return testutil.Recv(t, ch, testutil.BusWait, "PromptReady did not reach the keyring callback")
}
