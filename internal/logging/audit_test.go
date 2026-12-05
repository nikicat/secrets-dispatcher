package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Returns a logger for client "c" whose records decode into the returned
// function's result.
func recordingLogger(t *testing.T) (*Logger, func() map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	l := &Logger{Logger: slog.New(slog.NewJSONHandler(&buf, nil)), client: "c"}
	return l, func() map[string]any {
		var rec map[string]any
		require.NoError(t, json.Unmarshal(buf.Bytes(), &rec))
		delete(rec, "time")
		buf.Reset()
		return rec
	}
}

// A call's result follows the error it replies with, and what it returned is
// added after its arguments.
func TestCallEnd(t *testing.T) {
	l, record := recordingLogger(t)
	start := func() *Call { return l.Call("Collection.CreateItem", slog.String("collection", "/col")) }
	want := func(result string, extra map[string]any) map[string]any {
		rec := map[string]any{"level": "INFO", "msg": "dbus_call", "client": "c", "method": "Collection.CreateItem", "result": result, "collection": "/col"}
		for k, v := range extra {
			rec[k] = v
		}
		return rec
	}

	c := start()
	c.Add(slog.String("item", "/col/i1"))
	c.End(nil)
	assert.Equal(t, want("ok", map[string]any{"item": "/col/i1"}), record())

	c = start()
	c.Ignore()
	c.End(nil)
	assert.Equal(t, want("ignored", nil), record())

	start().End(dbustypes.ErrAccessDenied("no"))
	assert.Equal(t, want("denied", map[string]any{"error": "no"}), record())

	start().End(dbustypes.ErrFailed(dbus.ErrClosed))
	assert.Equal(t, want("error", map[string]any{"error": dbus.ErrClosed.Error()}), record())
}
