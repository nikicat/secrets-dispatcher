package testutil

import (
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// How long a test waits for a message that crosses dbus-daemon.
const BusWait = 5 * time.Second

// Starts a private session bus and returns its address. The test's cleanup stops it.
// The bus is another process, so a test that uses it runs on the real clock,
// outside synctest.
func StartDBusDaemon(t testing.TB) string {
	t.Helper()
	addr, _ := StartKillableDBusDaemon(t)
	return addr
}

// Works as StartDBusDaemon does, for a test that kills the bus itself before its cleanup runs.
func StartKillableDBusDaemon(t testing.TB) (addr string, kill func()) {
	t.Helper()
	socket := unixsock.Dir(t.TempDir()).Socket("bus")
	cmd := exec.Command("dbus-daemon", "--nofork", "--session", "--address="+socket.Address())
	require.NoError(t, cmd.Start(), "start dbus-daemon")
	kill = sync.OnceFunc(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	t.Cleanup(kill)
	require.Eventually(t, socket.Exists, 5*time.Second, 50*time.Millisecond, "dbus-daemon socket not created: %s", socket)
	return socket.Address(), kill
}
