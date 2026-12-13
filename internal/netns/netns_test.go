package netns

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Set in a process that nsenter started, to dial ProxyAddr and say who it is.
const dialEnv = "NETNS_TEST_DIAL"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == HelperCommand {
		os.Exit(Helper())
	}
	if os.Getenv(dialEnv) != "" {
		os.Exit(dial())
	}
	os.Exit(m.Run())
}

func dial() int {
	conn, err := net.Dial("tcp", ProxyAddr)
	if err != nil {
		return 1
	}
	defer conn.Close() //nolint:errcheck // the test reads what was written
	_, err = conn.Write([]byte(strconv.Itoa(os.Getuid()) + "\n"))
	if err != nil {
		return 1
	}
	return 0
}

func create(t *testing.T) *Namespace {
	t.Helper()
	ns, err := Create()
	if err != nil && errors.Is(err, os.ErrPermission) {
		t.Skipf("no unprivileged user namespaces here: %v", err)
	}
	require.NoError(t, err)
	t.Cleanup(func() { ns.Listener.Close(); ns.Close() }) //nolint:errcheck // the test is over
	return ns
}

func TestJoinedProcessReachesTheListener(t *testing.T) {
	if _, err := exec.LookPath("nsenter"); err != nil {
		t.Skip("no nsenter")
	}
	ns := create(t)
	dir := Dir(t.TempDir())
	require.NoError(t, ns.Link(dir))

	argv := dir.EnterCommand(os.Args[0])
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), dialEnv+"=1")
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())

	conn, err := ns.Listener.Accept()
	require.NoError(t, err)
	defer conn.Close() //nolint:errcheck // read only
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	assert.Equal(t, strconv.Itoa(os.Getuid())+"\n", line, "the joined process keeps its uid")
}

func TestNamespaceIsNotOurs(t *testing.T) {
	ns := create(t)
	dir := Dir(t.TempDir())
	require.NoError(t, ns.Link(dir))
	theirs, err := dir.Net().ID()
	require.NoError(t, err)
	ours, err := SelfNet.ID()
	require.NoError(t, err)
	assert.NotEqual(t, ours, theirs)
}
