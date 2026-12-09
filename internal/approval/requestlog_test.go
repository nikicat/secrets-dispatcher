package approval

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Holds the default logger's records as JSON objects, one per write.
type logLines struct {
	mu    sync.Mutex
	lines []map[string]any
}

func (l *logLines) Write(p []byte) (int, error) {
	var line map[string]any
	if err := json.Unmarshal(p, &line); err != nil {
		return 0, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
	return len(p), nil
}

// Returns the records with the given message, oldest first.
func (l *logLines) with(msg string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range l.lines {
		if line["msg"] == msg {
			out = append(out, line)
		}
	}
	return out
}

// Returns the one record with the given message and request ID, failing the
// test unless there is exactly one.
func (l *logLines) of(t *testing.T, msg string, id RequestID) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, line := range l.with(msg) {
		if line["request_id"] == string(id) {
			found = append(found, line)
		}
	}
	require.Len(t, found, 1, "%q lines of request %s", msg, id)
	return found[0]
}

// Sends the default logger's records to the returned lines until the test ends.
func captureLogLines(t *testing.T) *logLines {
	lines := &logLines{}
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lines, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return lines
}

// A prompted request logs what it asks for when created, and who decided it
// and how long it waited when resolved.
func TestRequestLogLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogLines(t)
		mgr := NewManagerForTest(ManagerConfig{})
		info := getSecretRequest()
		info.SenderInfo = LocalSenderForTest("gh", "/usr/bin/gh")

		call := startApproval(t.Context(), mgr, info)
		id := waitPendingID(t, mgr)
		time.Sleep(3 * time.Second)
		require.NoError(t, mgr.Decide(id, Approval(SurfaceWeb)))
		call.wait()

		created := logs.of(t, "request created", id)
		delete(created, "time")
		assert.Equal(t, map[string]any{
			"level":      "INFO",
			"msg":        "request created",
			"request_id": string(id),
			"type":       "get_secret",
			"operation":  "secret.read",
			"params":     "item=/test/item collection= label=",
			"summary":    "/test/item",
			"requester":  "gh[4242]",
		}, created)

		resolved := logs.of(t, "request resolved", id)
		delete(resolved, "time")
		assert.Equal(t, map[string]any{
			"level":      "INFO",
			"msg":        "request resolved",
			"request_id": string(id),
			"resolution": "approved",
			"by":         "web",
			"waited":     float64(3 * time.Second),
		}, resolved)
	})
}

// A remote requester is named by its client, and a shown field is cut to 100
// characters. The description stays out of the log.
func TestRequestLogLines_ShownFieldsAndRemoteRequester(t *testing.T) {
	logs := captureLogLines(t)
	mgr := NewManagerForTest(ManagerConfig{})
	body := strings.Repeat("x", 150)
	payload := HTTPRequestPayload{
		Op:         "github.issues.comment",
		Parameters: Params{{Name: "owner", Values: []string{"o"}}},
		Shown:      ShownFields{{Path: "body", Value: json.RawMessage(`"` + body + `"`)}},
		Method:     "POST",
		URL:        HTTPURLForTest("https://api.github.com/repos/o/r/issues/1/comments"),
		Text:       OperationText{Description: "the full description"},
	}
	id := mgr.Create(RequestInfo{Payload: payload, SenderInfo: SenderInfo{Client: RemoteName("laptop").Client()}})

	created := logs.of(t, "request created", id)
	assert.Equal(t, "remote:laptop", created["requester"])
	assert.Equal(t, map[string]any{"body": strings.Repeat("x", 99) + "…"}, created["shown"])
	assert.NotContains(t, created, "description")
}

// Each way a request ends names what decided it. A request that a burst rule
// covers is logged but stays out of History.
func TestRequestResolvedBy(t *testing.T) {
	ghRead := func() RequestInfo {
		info := getSecretRequest()
		info.SenderInfo = LocalSenderForTest("gh", "/usr/bin/gh")
		info.SenderInfo.Sender = busSender(":1.5").Sender
		return info
	}
	// Starts a prompted request, ends it with end, and returns its ID.
	prompted := func(t *testing.T, mgr *Manager, end func(context.CancelFunc, RequestID)) RequestID {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		call := startApproval(ctx, mgr, ghRead())
		id := waitPendingID(t, mgr)
		end(cancel, id)
		call.wait()
		return id
	}
	tests := []struct {
		name string
		cfg  ManagerConfig
		// Makes the request whose end is checked, and returns its ID.
		run       func(t *testing.T, mgr *Manager) RequestID
		want      map[string]any
		inHistory bool
	}{
		{"notification", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return prompted(t, mgr, func(_ context.CancelFunc, id RequestID) {
				require.NoError(t, mgr.Decide(id, Denial(SurfaceNotification)))
			})
		}, map[string]any{"resolution": "denied", "by": "notification"}, true},
		{"cli", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return prompted(t, mgr, func(_ context.CancelFunc, id RequestID) { require.NoError(t, mgr.Decide(id, Approval(SurfaceCLI))) })
		}, map[string]any{"resolution": "approved", "by": "cli"}, true},
		{"expiry", ManagerConfig{Timeout: time.Minute}, func(t *testing.T, mgr *Manager) RequestID {
			return prompted(t, mgr, func(context.CancelFunc, RequestID) { time.Sleep(time.Minute) })
		}, map[string]any{"resolution": "expired", "by": "expiry"}, true},
		{"cancelled", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return prompted(t, mgr, func(cancel context.CancelFunc, _ RequestID) { cancel() })
		}, map[string]any{"resolution": "cancelled", "by": "cancelled"}, true},
		{"shutdown", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return prompted(t, mgr, func(context.CancelFunc, RequestID) { mgr.Close() })
		}, map[string]any{"resolution": "cancelled", "by": "shutdown"}, true},
		{"rule", ManagerConfig{Rules: ResolveRules([]ConfigRule{{Name: "gh-reads", Process: &ProcessMatcher{Exe: MustGlob("/usr/bin/gh")}}})}, func(t *testing.T, mgr *Manager) RequestID {
			id, _, err := mgr.RequireApproval(t.Context(), ghRead())
			require.NoError(t, err)
			return id
		}, map[string]any{"resolution": "approved", "by": "rule", "rule": "gh-reads"}, true},
		{"burst", ManagerConfig{ApprovalWindow: time.Minute}, func(t *testing.T, mgr *Manager) RequestID {
			prompted(t, mgr, func(_ context.CancelFunc, id RequestID) { require.NoError(t, mgr.Decide(id, Approval(SurfaceCLI))) })
			id, _, err := mgr.RequireApproval(t.Context(), ghRead())
			require.NoError(t, err)
			return id
		}, map[string]any{"resolution": "approved", "by": "burst"}, false},
		{"no secret", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			id, err := mgr.Passthrough(RequestInfo{Payload: SearchPayload{}})
			require.NoError(t, err)
			return id
		}, map[string]any{"resolution": "approved", "by": "no_secret"}, true},
		{"no operation", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return mgr.Refuse(RequestInfo{Payload: HTTPRequestPayload{Draft: &HTTPDraft{}}})
		}, map[string]any{"resolution": "refused", "by": "no_operation"}, true},
		{"chrome dummy", ManagerConfig{IgnoreChromeDummy: true}, func(t *testing.T, mgr *Manager) RequestID {
			id, _, err := mgr.RequireApproval(t.Context(), RequestInfo{Payload: WritePayload{Object: chromeDummyItem()}})
			require.ErrorIs(t, err, ErrIgnored)
			return id
		}, map[string]any{"resolution": "ignored", "by": "chrome_dummy"}, true},
		{"trusted signer", ManagerConfig{}, func(t *testing.T, mgr *Manager) RequestID {
			return mgr.RecordAutoApprovedGPGSign(sampleGPGSignRequest(), GPGRan{}, DecisionTrustedSigner)
		}, map[string]any{"resolution": "approved", "by": "trusted_signer"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logs := captureLogLines(t)
				mgr := NewManagerForTest(tt.cfg)

				id := tt.run(t, mgr)
				synctest.Wait() // History learns of an end after its waiter returns

				logs.of(t, "request created", id)
				resolved := logs.of(t, "request resolved", id)
				for _, key := range []string{"time", "level", "msg", "request_id", "waited"} {
					delete(resolved, key)
				}
				assert.Equal(t, tt.want, resolved)
				_, ok := mgr.GetHistoryEntry(id)
				assert.Equal(t, tt.inHistory, ok, "in History")
			})
		})
	}
}

// Close ends every pending request as cancelled, so that its waiter returns.
func TestClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})
		calls := []*approvalCall{startApproval(t.Context(), mgr, getSecretRequest()), startApproval(t.Context(), mgr, getSecretRequest())}
		waitPending(t, mgr, 2)

		mgr.Close()

		for _, call := range calls {
			_, err := call.wait()
			assert.ErrorIs(t, err, ErrDenied)
		}
		assert.Zero(t, mgr.PendingCount())
		synctest.Wait()
		require.Len(t, mgr.History(), 2)
		for _, e := range mgr.History() {
			assert.Equal(t, ResolutionCancelled, e.Decision.Resolution())
			assert.Equal(t, decisionShutdown, e.Decision)
		}
	})
}
