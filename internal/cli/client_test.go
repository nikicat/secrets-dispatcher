package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/api"
	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// The API's lists as the fake server sends them.
type (
	pendingList = api.PendingList[json.RawMessage]
	historyList = api.HistoryList[json.RawMessage]
)

// Returns a pending entry of the given request that expires at the given time.
func pendingEntry(r RequestRecord, expires time.Time) PendingEntry {
	return PendingEntry{api.Pending[json.RawMessage]{Record: r, ExpiresAt: expires}}
}

// Returns a History entry of the given request, ended by the given decision at
// the given time.
func historyEntry(r RequestRecord, d approval.Decision, at time.Time) HistoryEntry {
	return HistoryEntry{api.History[json.RawMessage]{Request: r, Resolution: d.Resolution(), By: d.By(), ResolvedAt: at}}
}

// Returns the API's pending list of the given entries.
func pendingListOf(entries ...PendingEntry) pendingList {
	var l pendingList
	for _, e := range entries {
		l.Requests = append(l.Requests, e.Pending)
	}
	return l
}

// Returns the API's History list of the given entries.
func historyListOf(entries ...HistoryEntry) historyList {
	var l historyList
	for _, e := range entries {
		l.Entries = append(l.Entries, e.History)
	}
	return l
}

// Closes the server when the test ends.
func newTestClient(t *testing.T, token config.AuthToken, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewClient(config.ListenAddr(server.Listener.Addr().String()), token)
}

func TestClient_Pending(t *testing.T) {
	request := pendingEntry(RequestRecord{ID: "req-123", Target: approval.NewTargetName("Secret1"), CreatedAt: time.Now(), Type: approval.RequestTypeGetSecret}, time.Now().Add(5*time.Minute))

	const token config.AuthToken = "test-token"
	client := newTestClient(t, token, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/pending", r.URL.Path)
		got, err := config.ParseAuthorization(r.Header)
		assert.NoError(t, err)
		assert.Equal(t, token, got)
		json.NewEncoder(w).Encode(pendingListOf(request))
	})
	result, err := client.Pending(t.Context())
	require.NoError(t, err)

	require.Len(t, result, 1)
	assert.Equal(t, approval.RequestID("req-123"), result[0].Record().ID)
}

func TestClient_History(t *testing.T) {
	entry := historyEntry(RequestRecord{ID: "req-456", Type: approval.RequestTypeGetSecret}, approval.Approval(approval.SessionName("phone")), time.Now())

	client := newTestClient(t, "test-token", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/log", r.URL.Path)
		json.NewEncoder(w).Encode(historyListOf(entry))
	})
	result, err := client.History(t.Context())
	require.NoError(t, err)

	require.Len(t, result, 1)
	assert.Equal(t, approval.ResolutionApproved, result[0].Resolution)
}

// Fakes the API with these requests pending; it accepts only the verdict POSTed
// for the resolved request and fails on any other path.
type pendingAPI struct {
	ids      []approval.RequestID
	resolved approval.RequestID
	verdict  Verdict
}

func (p pendingAPI) client(t *testing.T) *Client {
	t.Helper()
	return newTestClient(t, "test-token", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/pending":
			var requests []PendingEntry
			for _, id := range p.ids {
				requests = append(requests, pendingEntry(RequestRecord{ID: id, Type: approval.RequestTypeGetSecret}, time.Time{}))
			}
			json.NewEncoder(w).Encode(pendingListOf(requests...))
		case p.verdict != nil && r.URL.Path == "/api/v1/pending/"+string(p.resolved)+"/"+string(p.verdict.action()):
			assert.Equal(t, http.MethodPost, r.Method)
		default:
			assert.Fail(t, "unexpected path", r.URL.Path)
		}
	})
}

func TestClient_Approve(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"abc-123-def"}, resolved: "abc-123-def", verdict: Approve{}}.client(t)
	id, err := client.Resolve(t.Context(), "abc-123-def", Approve{})
	require.NoError(t, err)
	assert.Equal(t, approval.RequestID("abc-123-def"), id)
}

func TestClient_Deny(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"xyz-789"}, resolved: "xyz-789", verdict: Deny{}}.client(t)
	id, err := client.Resolve(t.Context(), "xyz-789", Deny{})
	require.NoError(t, err)
	assert.Equal(t, approval.RequestID("xyz-789"), id)
}

func TestClient_PartialID_ExactMatch(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"abc", "abcdef"}, resolved: "abc", verdict: Approve{}}.client(t)
	// "abc" should match exactly, not be ambiguous with "abcdef"
	id, err := client.Resolve(t.Context(), "abc", Approve{})
	require.NoError(t, err)
	assert.Equal(t, approval.RequestID("abc"), id)
}

func TestClient_PartialID_PrefixMatch(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"abc-123-456", "def-789"}, resolved: "abc-123-456", verdict: Approve{}}.client(t)
	id, err := client.Resolve(t.Context(), "abc", Approve{})
	require.NoError(t, err)
	assert.Equal(t, approval.RequestID("abc-123-456"), id)
}

func TestClient_PartialID_Ambiguous(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"abc-123", "abc-456"}}.client(t)
	_, err := client.Resolve(t.Context(), "abc", Approve{})
	assert.ErrorContains(t, err, "ambiguous")
}

func TestClient_PartialID_NotFound(t *testing.T) {
	client := pendingAPI{ids: []approval.RequestID{"xyz-123"}}.client(t)
	_, err := client.Resolve(t.Context(), "abc", Approve{})
	assert.ErrorContains(t, err, "no request found")
}

func TestClient_Find_Pending(t *testing.T) {
	requests := pendingListOf(
		pendingEntry(RequestRecord{ID: "req-111", Type: approval.RequestTypeGetSecret}, time.Time{}),
		pendingEntry(RequestRecord{ID: "req-222", Type: approval.RequestTypeGetSecret, Target: approval.NewTargetName("two")}, time.Time{}),
	)

	client := newTestClient(t, "test-token", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pending":
			json.NewEncoder(w).Encode(requests)
		case "/api/v1/log":
			json.NewEncoder(w).Encode(historyList{})
		}
	})

	result, err := client.Find(t.Context(), "req-222")
	require.NoError(t, err)
	pending, ok := result.(PendingEntry)
	require.True(t, ok, "expected a pending request, got %+v", result)
	assert.Equal(t, "two", pending.Record().Target.String())
}

func TestClient_Find_History(t *testing.T) {
	resolvedAt := time.Now().Add(-time.Minute)

	client := newTestClient(t, "test-token", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pending":
			json.NewEncoder(w).Encode(pendingList{})
		case "/api/v1/log":
			json.NewEncoder(w).Encode(historyListOf(
				historyEntry(RequestRecord{ID: "old-req", Type: approval.RequestTypeGetSecret, Target: approval.NewTargetName("old")}, approval.Approval(approval.SessionName("phone")), resolvedAt),
			))
		}
	})

	result, err := client.Find(t.Context(), "old-req")
	require.NoError(t, err)
	entry, ok := result.(HistoryEntry)
	require.True(t, ok, "expected a History entry, got %+v", result)
	assert.Equal(t, "old", entry.Request.Target.String())
	assert.Equal(t, approval.ResolutionApproved, entry.Resolution)
}

func TestClient_Unauthorized(t *testing.T) {
	client := newTestClient(t, "bad-token", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(apiclient.ErrorResponse{Error: "unauthorized"})
	})
	_, err := client.Pending(t.Context())
	assert.ErrorContains(t, err, "unauthorized")
}

// The CLI reads the requester under the JSON keys that the API writes.
func TestPendingEntryDecodesRequester(t *testing.T) {
	var req PendingEntry
	require.NoError(t, json.Unmarshal([]byte(`{"type":"get_secret","data":{},"requester":{"type":"process","name":"gh","invoker":{"name":"gh","pid":42}}}`), &req))
	assert.Equal(t, approval.RequesterName("gh"), req.Record().Requester.Name())
	assert.Equal(t, procutil.PID(42), req.Record().Requester.SenderInfo().Invoker.PID)
}
