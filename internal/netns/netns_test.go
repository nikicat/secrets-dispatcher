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

	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// Set in a process that nsenter started, to dial ProxyAddr and say who it is.
const dialEnv = "NETNS_TEST_DIAL"

func TestMain(m *testing.M) {
	if IsHelper(os.Args[1:]) {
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
	_, err = conn.Write([]byte(strconv.Itoa(os.Getuid()) + "\n"))
	if err := errors.Join(err, conn.Close()); err != nil {
		return 1
	}
	return 0
}

func create(t *testing.T, dir Dir) *Namespace {
	t.Helper()
	ns, err := Create(dir)
	if err != nil && errors.Is(err, os.ErrPermission) {
		t.Skipf("no unprivileged user namespaces here: %v", err)
	}
	require.NoError(t, err)
	testutil.Close(t, ns.Listener)
	testutil.Close(t, ns)
	return ns
}

func TestJoinedProcessReachesTheListener(t *testing.T) {
	if _, err := exec.LookPath("nsenter"); err != nil {
		t.Skip("no nsenter")
	}
	dir := Dir(t.TempDir())
	ns := create(t, dir)

	argv := dir.EnterCommand(os.Args[0])
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), dialEnv+"=1")
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())

	conn, err := ns.Listener.Accept()
	require.NoError(t, err)
	testutil.Close(t, conn)
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	assert.Equal(t, strconv.Itoa(os.Getuid())+"\n", line, "the joined process keeps its uid")
}

func TestNamespaceIsNotOurs(t *testing.T) {
	dir := Dir(t.TempDir())
	create(t, dir)
	theirs, err := dir.Net().ID()
	require.NoError(t, err)
	ours, err := SelfNet.ID()
	require.NoError(t, err)
	assert.NotEqual(t, ours, theirs)
}

func TestHandoffRoundTrip(t *testing.T) {
	pair, err := unixsock.NewFilePair()
	require.NoError(t, err)
	testutil.Close(t, pair.Ours)
	testutil.Close(t, pair.Theirs)
	sent := handoffOf([]*os.File{testutil.TempFile(t), testutil.TempFile(t), testutil.TempFile(t)})

	require.NoError(t, sent.send(pair.Theirs))
	received, err := receiveHandoff(pair.Ours)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, received.close()) })

	for i, f := range received.files() {
		assert.True(t, testutil.SameFile(t, sent.files()[i], f), "file %d keeps its place", i)
	}
}

func TestIDTextRoundTrips(t *testing.T) {
	ours, err := SelfNet.ID()
	require.NoError(t, err)
	text, err := ours.MarshalText()
	require.NoError(t, err)
	var parsed ID
	require.NoError(t, parsed.UnmarshalText(text))
	assert.Equal(t, ours, parsed)
	for _, bad := range []string{"", "1", "1:", ":2", "1:x", "-1:2"} {
		assert.Error(t, parsed.UnmarshalText([]byte(bad)), bad)
	}
}

// A helper that exits for want of capabilities reads as os.ErrPermission, so
// that Create's caller can tell it apart.
func TestHelperExitErr(t *testing.T) {
	exit := func(code int) error { return exec.Command("sh", "-c", "exit "+strconv.Itoa(code)).Run() }
	assert.ErrorIs(t, helperExitErr(exit(exitNoPermission)), os.ErrPermission)
	assert.NotErrorIs(t, helperExitErr(exit(1)), os.ErrPermission)
	assert.NoError(t, helperExitErr(nil))
}
