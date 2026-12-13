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
	defer conn.Close() //nolint:errcheck // the test reads what was written
	_, err = conn.Write([]byte(strconv.Itoa(os.Getuid()) + "\n"))
	if err != nil {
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
	t.Cleanup(func() { ns.Listener.Close(); ns.Close() }) //nolint:errcheck // the test is over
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
	defer conn.Close() //nolint:errcheck // read only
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
	defer pair.Ours.Close()   //nolint:errcheck // the test is over
	defer pair.Theirs.Close() //nolint:errcheck // the test is over
	sent := handoffOf([]*os.File{tempFile(t), tempFile(t), tempFile(t)})

	require.NoError(t, sent.send(pair.Theirs))
	received, err := receiveHandoff(pair.Ours)
	require.NoError(t, err)
	defer received.close() //nolint:errcheck // the test is over

	for i, f := range received.files() {
		assert.True(t, sameFile(t, sent.files()[i], f), "file %d keeps its place", i)
	}
}

func tempFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "")
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() }) //nolint:errcheck // the test is over
	return f
}

func sameFile(t *testing.T, a, b *os.File) bool {
	t.Helper()
	ai, err := a.Stat()
	require.NoError(t, err)
	bi, err := b.Stat()
	require.NoError(t, err)
	return os.SameFile(ai, bi)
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
