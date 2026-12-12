package testutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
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
	return startDBusDaemon(t, t.TempDir())
}

// Works as StartDBusDaemon does, with a bus that starts the given command line
// when a client calls the given name and nobody owns it.
func StartActivatingDBusDaemon(t testing.TB, name dbustypes.Name, exec ...string) string {
	t.Helper()
	services := t.TempDir()
	service := fmt.Sprintf("[D-BUS Service]\nName=%s\nExec=%s\n", name, strings.Join(exec, " "))
	require.NoError(t, os.WriteFile(filepath.Join(services, string(name)+".service"), []byte(service), 0o600))
	addr, _ := startDBusDaemon(t, services)
	return addr
}

// Configures a session bus that activates only the services in its own service
// directory. It never activates the host's services, which could open windows
// on the desktop that runs the tests.
const busConfig = `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>%s</listen>
  <auth>EXTERNAL</auth>
  <servicedir>%s</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
`

func startDBusDaemon(t testing.TB, services string) (addr string, kill func()) {
	t.Helper()
	dir := unixsock.Dir(t.TempDir())
	socket := dir.Socket("bus")
	config := filepath.Join(dir.String(), "bus.conf")
	require.NoError(t, os.WriteFile(config, fmt.Appendf(nil, busConfig, socket.Address(), services), 0o600))
	cmd := exec.Command("dbus-daemon", "--nofork", "--config-file="+config)
	require.NoError(t, cmd.Start(), "start dbus-daemon")
	kill = sync.OnceFunc(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	t.Cleanup(kill)
	require.Eventually(t, socket.Exists, 5*time.Second, 50*time.Millisecond, "dbus-daemon socket not created: %s", socket)
	return socket.Address(), kill
}
