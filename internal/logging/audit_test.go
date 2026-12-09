package logging

import (
	"errors"
	"log/slog"
	"maps"
	"net/http/httptest"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// Returns a logger for client "c" and a function that returns its newest
// record with the given message, without its time.
func recordingLogger(t *testing.T) (*Logger, func(msg string) map[string]any) {
	t.Helper()
	logs := testutil.CaptureLogs(t, slog.LevelInfo)
	return New("c"), func(msg string) map[string]any {
		found := logs.Records(msg, nil)
		require.NotEmpty(t, found, "%q records", msg)
		rec := found[len(found)-1]
		delete(rec, "time")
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
		maps.Copy(rec, extra)
		return rec
	}

	c := start()
	c.Add(slog.String("item", "/col/i1"))
	c.End(nil)
	assert.Equal(t, want("ok", map[string]any{"item": "/col/i1"}), record("dbus_call"))

	c = start()
	c.Ignore()
	c.End(nil)
	assert.Equal(t, want("ignored", nil), record("dbus_call"))

	start().End(dbustypes.ErrAccessDenied("no"))
	assert.Equal(t, want("denied", map[string]any{"error": "no"}), record("dbus_call"))

	start().End(dbustypes.ErrFailed(dbus.ErrClosed))
	assert.Equal(t, want("error", map[string]any{"error": dbus.ErrClosed.Error()}), record("dbus_call"))
}

// A request's result follows its status or upstream error, and its URL leaves
// out the query.
func TestHTTPRequest(t *testing.T) {
	l, record := recordingLogger(t)
	req := httptest.NewRequest("GET", "https://api.example/x?token=s", nil)
	want := func(result string, extra map[string]any) map[string]any {
		rec := map[string]any{"level": "INFO", "msg": "http_request", "client": "c", "method": "GET", "url": "https://api.example/x", "result": result}
		maps.Copy(rec, extra)
		return rec
	}

	l.HTTP(req, nil).Forwarded(404)
	assert.Equal(t, want("ok", map[string]any{"status": 404.0}), record("http_request"))

	l.HTTP(req, nil).Refused(401, "no")
	assert.Equal(t, want("denied", map[string]any{"status": 401.0, "reason": "no"}), record("http_request"))

	l.HTTP(req, nil).Refused(502, "down")
	assert.Equal(t, want("error", map[string]any{"status": 502.0, "reason": "down"}), record("http_request"))

	l.HTTP(req, nil).Failed(errors.New("reset"))
	assert.Equal(t, want("error", map[string]any{"error": "reset"}), record("http_request"))
}

// A D-Bus call's and an HTTP request's records list the approval requests that
// they made, in order.
func TestRequestIDs(t *testing.T) {
	l, record := recordingLogger(t)

	c := l.Call("SearchItems")
	c.Request("a")
	c.Request("b")
	c.End(nil)
	assert.Equal(t, []any{"a", "b"}, record("dbus_call")["request_ids"])

	l.Call("OpenSession").End(nil)
	assert.NotContains(t, record("dbus_call"), "request_ids")

	l.HTTP(httptest.NewRequest("GET", "https://api.example/x", nil), []approval.RequestID{"c", "d"}).Forwarded(200)
	assert.Equal(t, []any{"c", "d"}, record("http_request")["request_ids"])
}
