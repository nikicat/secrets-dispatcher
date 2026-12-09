package testutil

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"
)

// Log records as text, which goroutines may write while the test reads them.
type Logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *Logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// Returns the records written so far.
func (l *Logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// Sends the default logger's records at the given level and above to the
// returned logs, as text, until the test ends.
func CaptureLogs(t testing.TB, level slog.Level) *Logs {
	t.Helper()
	logs := new(Logs)
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return logs
}
