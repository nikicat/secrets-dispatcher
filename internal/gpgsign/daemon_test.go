package gpgsign

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coder/websocket"
	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
	"github.com/nikicat/secrets-dispatcher/internal/wsmsg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCancelSigningRequest_Success(t *testing.T) {
	var gotPath string
	var gotMethod string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		json.NewEncoder(w).Encode(map[string]string{"status": "cancelled"})
	})

	err := client.CancelSigningRequest(context.Background(), "test-request-id")
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/pending/test-request-id/cancel", gotPath)
}

func TestCancelSigningRequest_NotFound(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	})

	err := client.CancelSigningRequest(context.Background(), "nonexistent-id")
	assert.Error(t, err, "404 response")
}

const testToken config.AuthToken = "test-token"

// Returns a DaemonClient of a test server that serves handler until the test
// ends.
func newTestClient(t *testing.T, handler http.HandlerFunc) *DaemonClient {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &DaemonClient{api: apiclient.New(apiclient.BaseURL(srv.URL), testToken, srv.Client())}
}

const testCommitMessage = "feat: add tests"

func testSignInfo() *approval.GPGSignInfo {
	return approval.CommitSignInfoForTest("my-repo", testCommitMessage)
}

func TestPostSigningRequest_Success(t *testing.T) {
	var gotPath, gotMethod, gotContentType string
	var gotAuth config.AuthToken
	var rawBody map[string]json.RawMessage
	var gotBody SignRequest

	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAuth, _ = config.ParseAuthorization(r.Header)
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &rawBody)
		json.Unmarshal(body, &gotBody)
		json.NewEncoder(w).Encode(SignResponse{RequestID: "req-abc-123"})
	})
	reqID, err := client.PostSigningRequest(context.Background(), testSignInfo())
	require.NoError(t, err)
	assert.Equal(t, approval.RequestID("req-abc-123"), reqID)
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/gpg-sign/request", gotPath)
	assert.Equal(t, "application/json", gotContentType)
	assert.Equal(t, testToken, gotAuth, "Bearer token")
	assert.NotContains(t, rawBody, "client", "the daemon names the client by its socket")
	assert.Equal(t, testCommitMessage, gotBody.GPGSignInfo.Signed().(approval.SignedCommit).Message)
}

func TestPostSigningRequest_ServerError(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := client.PostSigningRequest(context.Background(), testSignInfo())
	assert.ErrorContains(t, err, "500")
}

func TestPostSigningRequest_EmptyRequestID(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"request_id": ""})
	})
	_, err := client.PostSigningRequest(context.Background(), testSignInfo())
	assert.ErrorContains(t, err, "empty request_id")
}

// Returns a handler that upgrades to a WebSocket, sends the given messages as
// JSON and closes it.
func wsSender(t *testing.T, messages []any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if !assert.NoError(t, err, "websocket accept") {
			return
		}
		defer conn.CloseNow()

		for _, msg := range messages {
			data, err := json.Marshal(msg)
			if !assert.NoError(t, err, "marshal message") {
				return
			}
			if err := conn.Write(r.Context(), websocket.MessageText, data); err != nil {
				return // client may have closed
			}
		}
		conn.Close(websocket.StatusNormalClosure, "done")
	}
}

// A daemon WebSocket message as the WaitForResolution tests send it.
type wsMsg struct {
	wsmsg.Header
	RequestEnd
}

// Encodes the header's type beside the payload's fields, as the daemon does.
func (m wsMsg) MarshalJSON() ([]byte, error) {
	header, err := json.Marshal(m.Header)
	if err != nil {
		return nil, err
	}
	fields, err := json.Marshal(m.RequestEnd)
	if err != nil {
		return nil, err
	}
	return append(append(header[:len(header)-1], ','), fields[1:]...), nil
}

// The request that the WaitForResolution tests wait for.
const testRequestID = "req"

// Returns how the request testRequestID ends when the WebSocket sends msgs.
func waitForTestResolution(t *testing.T, ctx context.Context, msgs ...any) (SignOutcome, error) {
	t.Helper()
	conn, err := newTestClient(t, wsSender(t, msgs)).DialWebSocket(t.Context())
	require.NoError(t, err)
	defer conn.CloseNow()
	return WaitForResolution(ctx, conn, testRequestID)
}

// Returns the message of the given type that reports how the request with the
// given ID ended.
func ended(typ wsmsg.Type, id approval.RequestID, result approval.Resolution) wsMsg {
	return wsMsg{wsmsg.Header{Type: typ}, RequestEnd{ID: id, SignOutcome: SignOutcome{unsigned{result}}}}
}

// Returns the request_resolved message for request testRequestID, signed
// with the given gpg result.
func resolved(result approval.Resolution, gpg approval.GPGResult) wsMsg {
	return wsMsg{wsmsg.Header{Type: wsmsg.RequestResolved}, RequestEnd{ID: testRequestID, SignOutcome: SignOutcome{signed{result, gpg}}}}
}

func TestWaitForResolution(t *testing.T) {
	sig := []byte("-----BEGIN PGP SIGNATURE-----\ntest\n-----END PGP SIGNATURE-----")
	tests := []struct {
		name string
		msgs []any
		want SignOutcome
	}{
		{
			name: "approved",
			msgs: []any{resolved(approval.ResolutionApproved, approval.GPGRan{Signature: sig, Status: []byte("[GNUPG:] SIG_CREATED")})},
			want: SignOutcome{signed{approval.ResolutionApproved, approval.GPGRan{Signature: sig, Status: []byte("[GNUPG:] SIG_CREATED")}}},
		},
		{
			name: "auto-approved",
			msgs: []any{resolved(approval.ResolutionAutoApproved, approval.GPGRan{Signature: sig})},
			want: SignOutcome{signed{approval.ResolutionAutoApproved, approval.GPGRan{Signature: sig}}},
		},
		{
			name: "approved, gpg failed",
			msgs: []any{resolved(approval.ResolutionApproved, approval.GPGRan{Status: []byte("[GNUPG:] ERROR"), ExitCode: 2})},
			want: SignOutcome{signed{approval.ResolutionApproved, approval.GPGRan{Status: []byte("[GNUPG:] ERROR"), ExitCode: 2}}},
		},
		{
			name: "denied",
			msgs: []any{ended(wsmsg.RequestResolved, testRequestID, approval.ResolutionDenied)},
			want: SignOutcome{unsigned{approval.ResolutionDenied}},
		},
		{
			name: "expired",
			msgs: []any{ended(wsmsg.RequestExpired, testRequestID, approval.ResolutionExpired)},
			want: SignOutcome{unsigned{approval.ResolutionExpired}},
		},
		{
			name: "cancelled",
			msgs: []any{ended(wsmsg.RequestCancelled, testRequestID, approval.ResolutionCancelled)},
			want: SignOutcome{unsigned{approval.ResolutionCancelled}},
		},
		{
			name: "skips other requests and message types",
			msgs: []any{
				ended(wsmsg.RequestResolved, "other-req", approval.ResolutionDenied),
				ended(wsmsg.RequestExpired, "other-req-2", approval.ResolutionExpired),
				ended(wsmsg.Snapshot, testRequestID, approval.ResolutionApproved),
				ended(wsmsg.RequestCancelled, testRequestID, approval.ResolutionCancelled),
			},
			want: SignOutcome{unsigned{approval.ResolutionCancelled}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := waitForTestResolution(t, context.Background(), tt.msgs...)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestWaitForResolution_BadSignature(t *testing.T) {
	_, err := waitForTestResolution(t, context.Background(),
		json.RawMessage(`{"type":"request_resolved","id":"other-req","result":"approved","signature":"not base64!"}`),
		json.RawMessage(`{"type":"request_resolved","id":"`+testRequestID+`","result":"approved","signature":"not base64!"}`))
	assert.ErrorContains(t, err, "decode message for request "+testRequestID)
}

func TestWaitForResolution_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := waitForTestResolution(t, ctx, ended(wsmsg.Snapshot, testRequestID, approval.ResolutionApproved))
	assert.Error(t, err)
}

// An approval that carries no gpg output decodes, and the thin client then
// fails as a system error rather than handing git an empty signature.
func TestSignRemote_ApprovedWithoutOutput(t *testing.T) {
	socket := unixsock.Dir(t.TempDir()).Socket("remote")
	ln, err := socket.Listen()
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"result":"approved"}`)) //nolint:errcheck
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	outcome, err := SignRemote(context.Background(), socket, testSignInfo())
	require.NoError(t, err)
	assert.Equal(t, exitSystemError, outcome.report())
}
