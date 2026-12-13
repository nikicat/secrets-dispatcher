package testutil

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Closes c when the test ends, and fails the test when that errors.
func Close(t testing.TB, c io.Closer) {
	t.Helper()
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
}

// Returns an empty file that the test closes and removes when it ends.
func TempFile(t testing.TB) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "")
	require.NoError(t, err)
	Close(t, f)
	return f
}

// Checks whether two open files are the same file.
func SameFile(t testing.TB, a, b *os.File) bool {
	t.Helper()
	ai, err := a.Stat()
	require.NoError(t, err)
	bi, err := b.Stat()
	require.NoError(t, err)
	return os.SameFile(ai, bi)
}
