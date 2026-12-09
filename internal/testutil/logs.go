package testutil

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Log records as JSON lines, which goroutines may write while the test reads
// them.
type Logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *Logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// Returns the records written so far, one JSON object per line.
func (l *Logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// Returns the records with the given message that hold every given attribute
// value, oldest first. A value compares as JSON decodes it: a number is a
// float64 and a list is a []any.
func (l *Logs) Records(msg string, attrs map[string]any) []map[string]any {
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewBufferString(l.String()))
	for dec.More() {
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			panic(err) // the handler writes JSON
		}
		if rec["msg"] == msg && holds(rec, attrs) {
			out = append(out, rec)
		}
	}
	return out
}

// Returns the one record with the given message that holds every given
// attribute value. Fails the test unless there is exactly one.
func (l *Logs) Record(t testing.TB, msg string, attrs map[string]any) map[string]any {
	t.Helper()
	found := l.Records(msg, attrs)
	require.Len(t, found, 1, "%q records with %v", msg, attrs)
	return found[0]
}

// Reports whether the record holds every given attribute value.
func holds(rec, attrs map[string]any) bool {
	for k, v := range attrs {
		if !reflect.DeepEqual(rec[k], v) {
			return false
		}
	}
	return true
}

// Sends the default logger's records at the given level and above to the
// returned logs, as JSON, until the test ends.
func CaptureLogs(t testing.TB, level slog.Level) *Logs {
	t.Helper()
	logs := new(Logs)
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return logs
}
