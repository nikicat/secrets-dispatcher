package unixsock_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

func TestFileConnRoundTrip(t *testing.T) {
	pair, err := unixsock.NewFilePair()
	require.NoError(t, err)
	testutil.Close(t, pair.Ours)
	testutil.Close(t, pair.Theirs)
	sent := []*os.File{testutil.TempFile(t), testutil.TempFile(t)}

	require.NoError(t, pair.Theirs.SendFiles(sent...))
	received, err := pair.Ours.ReceiveFiles(len(sent))
	require.NoError(t, err)
	for _, f := range received {
		testutil.Close(t, f)
	}

	require.Len(t, received, len(sent))
	for i, f := range received {
		assert.True(t, testutil.SameFile(t, sent[i], f), "file %d keeps its place", i)
	}
}

func TestReceiveFilesErrsOnClose(t *testing.T) {
	pair, err := unixsock.NewFilePair()
	require.NoError(t, err)
	testutil.Close(t, pair.Ours)
	require.NoError(t, pair.Theirs.Close())

	_, err = pair.Ours.ReceiveFiles(1)
	assert.Error(t, err)
}
