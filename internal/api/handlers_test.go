package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The proxy client and its socket that the fixtures report.
const (
	testClient approval.ClientName = "test-client"
	testSocket unixsock.Path       = "/path/to/socket"
)

// Mints a live browser session on the given auth and returns its "session=<id>" Cookie
// header value.
func mintSession(t *testing.T, auth *Auth) string {
	t.Helper()
	rr := httptest.NewRecorder()
	require.NoError(t, auth.SetSessionCookie(rr), "mint session")
	cookies := rr.Result().Cookies()
	require.NotEmpty(t, cookies, "SetSessionCookie set no cookie")
	return cookies[0].Name + "=" + cookies[0].Value
}

// Fails the test unless the response has the given status, and prints the body
// when it does not.
func requireStatus(t *testing.T, rr *httptest.ResponseRecorder, want int) {
	t.Helper()
	require.Equalf(t, want, rr.Code, "body: %s", rr.Body.String())
}

// Fails the test as requireStatus does, and returns the JSON body decoded as T.
func decodeResponse[T any](t *testing.T, rr *httptest.ResponseRecorder, wantStatus int) T {
	t.Helper()
	requireStatus(t, rr, wantStatus)
	var body T
	require.NoError(t, json.NewDecoder(rr.Body).Decode(&body), "decode response")
	return body
}

// Serves a request with the given method, path and JSON body through the routes
// that the given handlers register, as the server does behind its auth, and returns the
// response.
func serve(handlers *Handlers, method, path string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	mux := http.NewServeMux()
	handlers.register(mux)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// Returns handlers over the given manager, with a test auth and one client.
func testHandlers(t *testing.T, mgr *approval.Manager) *Handlers {
	t.Helper()
	auth := newTestAuth(t)
	signer := NewGPGSigner(mgr, proxy.SlowCallNotifier{})
	signer.gpg = &fakeGPGRunner{res: testSignature}
	return NewHandlers(ServerConfig{Manager: mgr, Signer: signer, Auth: auth}, oneClient(testClient, testSocket))
}

// A get_secret request that a test started and that its manager holds pending.
type pendingRequest struct {
	ID   approval.RequestID
	done <-chan error
}

// Returns RequireApproval's error once the request is resolved, and fails the
// test when that takes over a second.
func (p pendingRequest) wait(t *testing.T) error {
	t.Helper()
	return testutil.Recv(t, p.done, time.Second, "RequireApproval did not unblock")
}

// Starts a get_secret request from testClient for the given items in the
// background, and returns the channel that receives RequireApproval's error.
func startRequest(ctx context.Context, mgr *approval.Manager, items ...approval.SecretObject) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, _, err := mgr.RequireApproval(ctx, approval.RequestInfo{Payload: approval.GetSecretPayload{Objects: items}, SenderInfo: approval.SenderInfo{Client: testClient}})
		done <- err
	}()
	return done
}

// Starts a request as startRequest does, and returns once the manager lists it
// as pending. The request is cancelled when the test ends.
func startPending(t *testing.T, mgr *approval.Manager, items ...approval.SecretObject) pendingRequest {
	t.Helper()
	done := startRequest(t.Context(), mgr, items...)
	return pendingRequest{ID: waitPending(t, mgr).ID, done: done}
}

// Returns the one request that the given manager holds pending, once it does.
func waitPending(t *testing.T, mgr *approval.Manager) approval.Pending {
	t.Helper()
	var pending []approval.Pending
	require.Eventually(t, func() bool {
		pending = mgr.Pending()
		return len(pending) == 1
	}, 2*time.Second, 10*time.Millisecond, "request did not go pending")
	return pending[0]
}

func TestHandleStatus(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/status", nil)

	resp := decodeResponse[StatusResponse](t, rr, http.StatusOK)

	assert.True(t, resp.Running)
	assert.Zero(t, resp.PendingCount)
	require.Len(t, resp.Clients, 1)
	assert.Equal(t, testClient, resp.Clients[0].Name)
	assert.Equal(t, testSocket, resp.Clients[0].SocketPath)
}

func TestHandleStatus_WrongMethod(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodPost, "/api/v1/status", nil)

	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

func TestHandlePendingList_Empty(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/pending", nil)

	resp := decodeResponse[PendingListResponse](t, rr, http.StatusOK)

	assert.Empty(t, resp.Requests)
}

func TestHandlePendingList_WithRequests(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	startPending(t, mgr, approval.SecretObject{Path: "/test/item1"}, approval.SecretObject{Path: "/test/item2"})

	rr := serve(handlers, http.MethodGet, "/api/v1/pending", nil)

	resp := decodeResponse[PendingListResponse](t, rr, http.StatusOK)

	require.Len(t, resp.Requests, 1)

	r := resp.Requests[0]
	assert.Equal(t, testClient, r.Requester.SenderInfo().Client)
	get := r.Data.(approval.GetSecretPayload)
	assert.Len(t, get.Objects, 2)
}

func TestHandleApprove_Success(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item"})

	rr := serve(handlers, http.MethodPost, "/api/v1/pending/"+string(pending.ID)+"/approve", nil)

	resp := decodeResponse[ActionResponse](t, rr, http.StatusOK)

	assert.Equal(t, ActionApproved, resp.Status)

	assert.NoError(t, pending.wait(t), "RequireApproval on approve")
}

func TestHandleApprove_NotFound(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodPost, "/api/v1/pending/nonexistent-id/approve", nil)

	assertErrorBody(t, rr, http.StatusNotFound, "request not found or expired")
}

func TestHandleApprove_WrongMethod(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/pending/some-id/approve", nil)

	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

// A rule's duration is a Go duration above 0 and at most
// approval.MaxRuleDuration. A request without one stays pending.
func TestHandleApproveAndAddRule_Duration(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)
	pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item"})
	path := apiclient.ActionPath(pending.ID, apiclient.ActionApproveAndAddRule)
	durationBody := func(d time.Duration) string { return fmt.Sprintf(`{"duration":%q}`, d) }

	for _, body := range []string{`{}`, `{"duration":"soon"}`, `{"duration":600}`, `{"duration":"-1m"}`, durationBody(approval.MaxRuleDuration + time.Minute)} {
		rr := serve(handlers, http.MethodPost, path, strings.NewReader(body))
		assert.Equal(t, http.StatusBadRequest, rr.Code, body)
	}
	// The testClient sender has no executable, so a valid duration reaches the rule check.
	rr := serve(handlers, http.MethodPost, path, strings.NewReader(durationBody(approval.MaxRuleDuration)))
	assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)
	_, ok := mgr.GetPending(pending.ID)
	assert.True(t, ok, "the request stays pending")
}

func TestHandleDeny_Success(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item"})

	rr := serve(handlers, http.MethodPost, "/api/v1/pending/"+string(pending.ID)+"/deny", nil)

	resp := decodeResponse[ActionResponse](t, rr, http.StatusOK)

	assert.Equal(t, ActionDenied, resp.Status)

	assert.Equal(t, approval.ErrDenied, pending.wait(t), "RequireApproval on deny")
}

func TestHandleCancel_Success(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item"})

	rr := serve(handlers, http.MethodPost, "/api/v1/pending/"+string(pending.ID)+"/cancel", nil)

	resp := decodeResponse[ActionResponse](t, rr, http.StatusOK)

	assert.Equal(t, ActionCancelled, resp.Status)
}

func TestHandleCancel_NotFound(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodPost, "/api/v1/pending/nonexistent-id/cancel", nil)

	assert.Equal(t, http.StatusNotFound, rr.Code)
}

func TestHandleCancel_WrongMethod(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/pending/some-id/cancel", nil)

	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

func TestHandleLog_Empty(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/log", nil)

	resp := decodeResponse[HistoryResponse](t, rr, http.StatusOK)

	assert.Empty(t, resp.Entries, "no history yet")
}

func TestHandleLog_WithHistory(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	pending := startPending(t, mgr, approval.SecretObject{Path: "/test/item", Label: "Test Item"})

	require.NoError(t, mgr.Decide(pending.ID, approval.Approval(approval.SurfaceCLI)))
	require.NoError(t, pending.wait(t))

	rr := serve(handlers, http.MethodGet, "/api/v1/log", nil)

	resp := decodeResponse[HistoryResponse](t, rr, http.StatusOK)

	require.Len(t, resp.Entries, 1)

	entry := resp.Entries[0]
	assert.Equal(t, approval.ResolutionApproved, entry.Resolution)
	assert.Equal(t, approval.Approval(approval.SurfaceCLI).By(), entry.By)
	assert.Equal(t, pending.ID, entry.Request.ID)
	assert.Equal(t, testClient, entry.Request.Requester.SenderInfo().Client)
}

func TestWriteJSON(t *testing.T) {
	rr := httptest.NewRecorder()

	writeJSON(rr, ActionResponse{Status: ActionApproved})

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.Equal(t, `{"status":"approved"}`+"\n", rr.Body.String())
}

func TestWriteJSON_Unencodable(t *testing.T) {
	rr := httptest.NewRecorder()

	writeJSON(rr, make(chan int))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.Equal(t, `{"error":"failed to encode response"}`+"\n", rr.Body.String())
}

// The client reads the message of an error answer that the API writes.
func TestWriteError_ClientReadsMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, "request not found or expired", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	client := apiclient.New(apiclient.BaseURL(srv.URL), config.AuthToken("token"), srv.Client())

	_, err := apiclient.GetJSON[struct{}](t.Context(), client, "/")
	require.EqualError(t, err, "daemon returned status 404: request not found or expired")
}
