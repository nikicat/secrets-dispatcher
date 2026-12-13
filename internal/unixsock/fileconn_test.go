package unixsock

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileConnRoundTrip(t *testing.T) {
	pair, err := NewFilePair()
	require.NoError(t, err)
	defer pair.Ours.Close()   //nolint:errcheck // the test is over
	defer pair.Theirs.Close() //nolint:errcheck // the test is over
	sent := []*os.File{tempFile(t), tempFile(t)}

	require.NoError(t, pair.Theirs.SendFiles(sent...))
	received, err := pair.Ours.ReceiveFiles(len(sent))
	require.NoError(t, err)
	defer closeAll(received) //nolint:errcheck // the test is over

	require.Len(t, received, len(sent))
	for i, f := range received {
		assert.True(t, sameFile(t, sent[i], f), "file %d keeps its place", i)
	}
}

func TestReceiveFilesErrsOnClose(t *testing.T) {
	pair, err := NewFilePair()
	require.NoError(t, err)
	defer pair.Ours.Close() //nolint:errcheck // the test is over
	require.NoError(t, pair.Theirs.Close())

	_, err = pair.Ours.ReceiveFiles(1)
	assert.Error(t, err)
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
