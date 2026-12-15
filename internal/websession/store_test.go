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
	"github.com/nikicat/secrets-dispatcher/internal/push"
)

const idle = time.Hour

func open(t *testing.T, file File) *Store {
	t.Helper()
	s, err := Open(t.Context(), file, idle)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func dbFile(t *testing.T) File { return File(filepath.Join(t.TempDir(), "sessions.db")) }

func TestCookieNamesItsSession(t *testing.T) {
	s := open(t, dbFile(t))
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
	file := dbFile(t)
	first, err := Open(t.Context(), file, idle)
	require.NoError(t, err)
	c, err := first.Start(t.Context(), "phone")
	require.NoError(t, err)
	require.NoError(t, first.Close())

	info, err := os.Stat(string(file))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	data, err := os.ReadFile(string(file))
	require.NoError(t, err)
	assert.NotContains(t, string(data), string(c))

	name, err := open(t, file).Lookup(t.Context(), c)
	require.NoError(t, err)
	assert.Equal(t, approval.SessionName("phone"), name)
}

func TestStartUnderATakenNameEndsTheOldSession(t *testing.T) {
	s := open(t, dbFile(t))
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
	s := open(t, dbFile(t))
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
		s := open(t, dbFile(t))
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
		s := open(t, dbFile(t))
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

// Checking that a cookie is live records no use, so the session still expires.
func TestLiveRecordsNoUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := open(t, dbFile(t))
		c, err := s.Start(t.Context(), "phone")
		require.NoError(t, err)

		time.Sleep(idle - time.Minute)
		live, err := s.Live(t.Context(), c)
		require.NoError(t, err)
		assert.True(t, live)
		time.Sleep(2 * time.Minute)

		live, err = s.Live(t.Context(), c)
		require.NoError(t, err)
		assert.False(t, live)
	})
}

func subscription(endpoint string) push.Subscription {
	return push.Subscription{Endpoint: push.Endpoint(endpoint), Keys: push.Keys{P256dh: "p256dh", Auth: "auth"}}
}

func start(t *testing.T, s *Store, name approval.SessionName) Cookie {
	t.Helper()
	c, err := s.Start(t.Context(), name)
	require.NoError(t, err)
	return c
}

func TestPushTargetsAreTheSubscribedSessions(t *testing.T) {
	s := open(t, dbFile(t))
	phone, laptop := start(t, s, "phone"), start(t, s, "laptop")
	start(t, s, "tablet")
	require.NoError(t, s.SetPushSubscription(t.Context(), phone, subscription("https://push.example/old")))
	require.NoError(t, s.SetPushSubscription(t.Context(), phone, subscription("https://push.example/phone")))
	require.NoError(t, s.SetPushSubscription(t.Context(), laptop, subscription("https://push.example/laptop")))
	require.NoError(t, s.DeletePushSubscription(t.Context(), laptop))

	targets, err := s.PushTargets(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []PushTarget{{"phone", subscription("https://push.example/phone")}}, targets)
}

func TestPushSubscriptionEndsWithItsSession(t *testing.T) {
	s := open(t, dbFile(t))
	revoked, relogged := start(t, s, "revoked"), start(t, s, "relogged")
	require.NoError(t, s.SetPushSubscription(t.Context(), revoked, subscription("https://push.example/revoked")))
	require.NoError(t, s.SetPushSubscription(t.Context(), relogged, subscription("https://push.example/relogged")))

	require.NoError(t, s.Revoke(t.Context(), "revoked"))
	start(t, s, "relogged")

	targets, err := s.PushTargets(t.Context())
	require.NoError(t, err)
	assert.Empty(t, targets)
	assert.ErrorIs(t, s.SetPushSubscription(t.Context(), revoked, subscription("https://push.example/again")), ErrNoSession)
}

func TestOldCookieCannotSubscribeAfterRelogin(t *testing.T) {
	s := open(t, dbFile(t))
	old := start(t, s, "phone")
	start(t, s, "phone")

	assert.ErrorIs(t, s.SetPushSubscription(t.Context(), old, subscription("https://push.example/old")), ErrNoSession)
	targets, err := s.PushTargets(t.Context())
	require.NoError(t, err)
	assert.Empty(t, targets)
}

func TestExpiredSessionIsNoPushTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := open(t, dbFile(t))
		c := start(t, s, "phone")
		require.NoError(t, s.SetPushSubscription(t.Context(), c, subscription("https://push.example/phone")))

		time.Sleep(idle + time.Minute)

		targets, err := s.PushTargets(t.Context())
		require.NoError(t, err)
		assert.Empty(t, targets)
		assert.ErrorIs(t, s.SetPushSubscription(t.Context(), c, subscription("https://push.example/again")), ErrNoSession)
	})
}

// A drop after a failed push spares a subscription the session set since.
func TestDeletePushTargetSparesANewerSubscription(t *testing.T) {
	s := open(t, dbFile(t))
	phone := start(t, s, "phone")
	require.NoError(t, s.SetPushSubscription(t.Context(), phone, subscription("https://push.example/old")))
	old, err := s.PushTargets(t.Context())
	require.NoError(t, err)
	require.NoError(t, s.SetPushSubscription(t.Context(), phone, subscription("https://push.example/new")))

	require.NoError(t, s.DeletePushTarget(t.Context(), old[0]))
	targets, err := s.PushTargets(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []PushTarget{{"phone", subscription("https://push.example/new")}}, targets)

	require.NoError(t, s.DeletePushTarget(t.Context(), targets[0]))
	targets, err = s.PushTargets(t.Context())
	require.NoError(t, err)
	assert.Empty(t, targets)
}
