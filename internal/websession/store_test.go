package websession

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

const idle = time.Hour

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path, idle)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func dbPath(t *testing.T) string { return filepath.Join(t.TempDir(), "sessions.db") }

func TestCookieNamesItsSession(t *testing.T) {
	s := open(t, dbPath(t))
	phone, err := s.Start(t.Context(), "phone")
	require.NoError(t, err)
	laptop, err := s.Start(t.Context(), "laptop")
	require.NoError(t, err)

	for c, want := range map[Cookie]approval.SessionName{phone: "phone", laptop: "laptop"} {
		got, err := s.Lookup(t.Context(), c)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	_, err = s.Lookup(t.Context(), "not-a-cookie")
	assert.ErrorIs(t, err, ErrNoSession)
}

// A session outlives its store, and the file keeps only the cookie's hash.
func TestSessionOutlivesTheStore(t *testing.T) {
	path := dbPath(t)
	first, err := Open(t.Context(), path, idle)
	require.NoError(t, err)
	c, err := first.Start(t.Context(), "phone")
	require.NoError(t, err)
	require.NoError(t, first.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(data), string(c))

	name, err := open(t, path).Lookup(t.Context(), c)
	require.NoError(t, err)
	assert.Equal(t, approval.SessionName("phone"), name)
}

func TestStartUnderATakenNameEndsTheOldSession(t *testing.T) {
	s := open(t, dbPath(t))
	old, err := s.Start(t.Context(), "phone")
	require.NoError(t, err)
	_, err = s.Start(t.Context(), "phone")
	require.NoError(t, err)

	_, err = s.Lookup(t.Context(), old)
	assert.ErrorIs(t, err, ErrNoSession)
	list, err := s.List(t.Context())
	require.NoError(t, err)
	assert.Len(t, list, 1)
}

func TestRevoke(t *testing.T) {
	s := open(t, dbPath(t))
	c, err := s.Start(t.Context(), "phone")
	require.NoError(t, err)

	require.NoError(t, s.Revoke(t.Context(), "phone"))
	_, err = s.Lookup(t.Context(), c)
	assert.ErrorIs(t, err, ErrNoSession)
	assert.ErrorIs(t, s.Revoke(t.Context(), "phone"), ErrNoSession)
}

// A session expires after its idle time without use, and each use restarts it.
func TestIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := open(t, dbPath(t))
		used, err := s.Start(t.Context(), "used")
		require.NoError(t, err)
		_, err = s.Start(t.Context(), "idle")
		require.NoError(t, err)

		time.Sleep(idle - time.Minute)
		_, err = s.Lookup(t.Context(), used)
		require.NoError(t, err)
		time.Sleep(2 * time.Minute)

		list, err := s.List(t.Context())
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, approval.SessionName("used"), list[0].Name)
		assert.ErrorIs(t, s.Revoke(t.Context(), "idle"), ErrNoSession)

		time.Sleep(idle)
		_, err = s.Lookup(t.Context(), used)
		assert.ErrorIs(t, err, ErrNoSession)
	})
}

// A use within touchEvery of the last written one is not written, so the
// session expires sooner than its idle time after that use.
func TestUnwrittenUseExpiresEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := open(t, dbPath(t))
		c, err := s.Start(t.Context(), "phone")
		require.NoError(t, err)

		time.Sleep(touchEvery - time.Second)
		_, err = s.Lookup(t.Context(), c)
		require.NoError(t, err)
		time.Sleep(idle - touchEvery)

		list, err := s.List(t.Context())
		require.NoError(t, err)
		assert.Len(t, list, 1, "live until idle after the written use")
		time.Sleep(2 * time.Second)
		_, err = s.Lookup(t.Context(), c)
		assert.ErrorIs(t, err, ErrNoSession, "expired before idle after the last use")
	})
}
