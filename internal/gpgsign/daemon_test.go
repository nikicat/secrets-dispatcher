package gpgsign

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testToken config.AuthToken = "test-token"

// Returns a client of a test server that serves handler until the test ends.
func newTestAPI(t *testing.T, handler http.HandlerFunc) apiclient.Client {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return apiclient.New(apiclient.BaseURL(srv.URL), testToken, srv.Client())
}

const testCommitMessage = "feat: add tests"

func testSignInfo() *approval.GPGSignInfo {
	return approval.CommitSignInfoForTest("my-repo", testCommitMessage)
}

func TestSignThrough_Request(t *testing.T) {
	var gotPath, gotMethod, gotContentType string
	var gotAuth config.AuthToken
	var rawBody map[string]json.RawMessage
	var gotBody SignRequest

	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAuth, _ = config.ParseAuthorization(r.Header)
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &rawBody)
		json.Unmarshal(body, &gotBody)
		json.NewEncoder(w).Encode(Unsigned(approval.ResolutionDenied))
	})
	_, err := signThrough(context.Background(), api, apiclient.PathGPGSign, testSignInfo())
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/api/v1/gpg-sign/request", gotPath)
	assert.Equal(t, "application/json", gotContentType)
	assert.Equal(t, testToken, gotAuth, "Bearer token")
	assert.NotContains(t, rawBody, "client", "the daemon names the client by its socket")
	assert.Equal(t, testCommitMessage, gotBody.GPGSignInfo.Signed().(approval.SignedCommit).Message)
}

// Returns how a request ends when the daemon answers with body.
func signAnswered(t *testing.T, ctx context.Context, body string) (SignOutcome, error) {
	t.Helper()
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body)) //nolint:errcheck
	})
	return signThrough(ctx, api, apiclient.PathGPGSign, testSignInfo())
}

func TestSignThrough_Outcomes(t *testing.T) {
	sig := []byte("-----BEGIN PGP SIGNATURE-----\ntest\n-----END PGP SIGNATURE-----")
	for _, want := range []SignOutcome{
		Signed(approval.ResolutionApproved, approval.GPGRan{Signature: sig, Status: []byte("[GNUPG:] SIG_CREATED")}),
		Signed(approval.ResolutionApproved, approval.GPGRan{Status: []byte("[GNUPG:] ERROR"), ExitCode: 2}),
		Unsigned(approval.ResolutionDenied),
		Unsigned(approval.ResolutionExpired),
		Unsigned(approval.ResolutionCancelled),
	} {
		data, err := json.Marshal(want)
		require.NoError(t, err)
		t.Run(string(data), func(t *testing.T) {
			got, err := signAnswered(t, context.Background(), string(data))
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestSignThrough_BadSignature(t *testing.T) {
	_, err := signAnswered(t, context.Background(), `{"result":"approved","signature":"not base64!","exit_code":0}`)
	assert.Error(t, err)
}

func TestSignThrough_ServerError(t *testing.T) {
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := signThrough(context.Background(), api, apiclient.PathGPGSign, testSignInfo())
	assert.ErrorContains(t, err, "500")
}

func TestSignThrough_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := signAnswered(t, ctx, `{"result":"denied"}`)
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
