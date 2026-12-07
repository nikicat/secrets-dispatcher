package secretservice

import (
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// Returns a mock Secret Service on a private bus and a client of it.
func mockClient(t *testing.T) (*testutil.MockSecretService, Client) {
	addr := testutil.StartDBusDaemon(t)
	connect := func() *dbus.Conn {
		conn, err := dbus.Connect(addr)
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	mock := testutil.NewMockSecretService()
	require.NoError(t, mock.Register(connect()))
	return mock, NewClient(connect())
}

func TestRead(t *testing.T) {
	mock, client := mockClient(t)
	attrs := dbustypes.Attributes{"service": "gh:github.com"}
	mock.AddItem("gh", attrs, []byte("ghp_alice"))

	value, err := client.Read(t.Context(), attrs)
	require.NoError(t, err)
	assert.Equal(t, []byte("ghp_alice"), value)

	_, err = client.Read(t.Context(), dbustypes.Attributes{"service": "slack"})
	assert.ErrorIs(t, err, ErrNoItem)
	mock.SetLocked(true)
	_, err = client.Read(t.Context(), attrs)
	assert.ErrorIs(t, err, ErrLocked)
}

var aliceItem = dbustypes.ItemProperties{Label: "alice", Attributes: dbustypes.Attributes{"app": "alice"}}

// A stored item replaces the one with the same attributes.
func TestStoreReplaces(t *testing.T) {
	mock, client := mockClient(t)
	require.NoError(t, client.Store(t.Context(), aliceItem, []byte("one"), "text/plain"))
	require.NoError(t, client.Store(t.Context(), aliceItem, []byte("two"), "text/plain"))
	assert.Equal(t, 1, mock.ItemCount())
	value, err := client.Read(t.Context(), aliceItem.Attributes)
	require.NoError(t, err)
	assert.Equal(t, []byte("two"), value)
}

func TestStoreLocked(t *testing.T) {
	mock, client := mockClient(t)
	mock.SetLocked(true)
	err := client.Store(t.Context(), aliceItem, []byte("one"), "text/plain")
	assert.ErrorIs(t, err, ErrLocked)
	assert.Zero(t, mock.ItemCount())
}
