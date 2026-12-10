package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A JSON request body whose display fields agree with its commit_object.
const validGPGSignBody = `{
	"gpg_sign_info": {
		"repo_name":     "myrepo",
		"commit_msg":    "fix: thing",
		"author":        "A",
		"committer":     "A",
		"key_id":        "ABCD1234",
		"changed_files": ["main.go"],
		"commit_object": "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A\ncommitter A\n\nfix: thing\n"
	}
}`

// Posts the given body to the gpg-sign request handler and returns its response.
func postGPGSign(t *testing.T, h *Handlers, body string) *httptest.ResponseRecorder {
	t.Helper()
	return serve(h, http.MethodPost, "/api/v1/gpg-sign/request", strings.NewReader(body))
}

// Returns the signing context of the given request, failing the test when it
// is not a gpg_sign request.
func requireGPGSign(t *testing.T, req *approval.Request) *approval.GPGSignInfo {
	t.Helper()
	sign, ok := req.Payload.(*approval.GPGSignInfo)
	require.True(t, ok, "not a gpg_sign request")
	return sign
}

// Returns the given object's bytes as a JSON string.
func jsonString(t *testing.T, object approval.SignedObject) string {
	t.Helper()
	raw, err := json.Marshal(string(object))
	require.NoError(t, err)
	return string(raw)
}

// Posts the given body as postGPGSign does, in the background. The returned
// channel yields the response once the request ends.
func postGPGSignAsync(t *testing.T, h *Handlers, body string) <-chan *httptest.ResponseRecorder {
	return testutil.Go(func() *httptest.ResponseRecorder { return postGPGSign(t, h, body) })
}

// Posts the given body as postGPGSign does, and returns the request it leaves
// pending. The request is cancelled when the test ends, which ends the post.
func postGPGSignPending(t *testing.T, mgr *approval.Manager, h *Handlers, body string) approval.Pending {
	t.Helper()
	done := postGPGSignAsync(t, h, body)
	p := waitPending(t, mgr)
	t.Cleanup(func() {
		mgr.Decide(p.ID, approval.DecisionCancelled) //nolint:errcheck // decided meanwhile is fine
		testutil.Recv(t, done, time.Second, "the post did not end")
	})
	return p
}

// The response waits for the user's decision, and carries the signature of an
// approved request.
func TestHandleGPGSignRequest_Outcome(t *testing.T) {
	for _, tt := range []struct {
		decision approval.Decision
		want     gpgsign.SignOutcome
	}{
		{approval.Approval(approval.SurfaceCLI), gpgsign.Signed(testSignature)},
		{approval.Denial(approval.SurfaceCLI), gpgsign.Unsigned(approval.ResolutionDenied)},
	} {
		t.Run(string(tt.decision.Resolution()), func(t *testing.T) {
			mgr := approval.NewManagerForTest(approval.ManagerConfig{})
			done := postGPGSignAsync(t, testHandlers(t, mgr), validGPGSignBody)

			require.NoError(t, mgr.Decide(waitPending(t, mgr).ID, tt.decision))

			assert.Equal(t, tt.want, decodeResponse[gpgsign.SignOutcome](t, testutil.Recv(t, done, time.Second, "the post did not end"), http.StatusOK))
		})
	}
}

func TestHandleGPGSignRequest_MissingGPGSignInfo(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := postGPGSign(t, handlers, `{}`)

	assert.Equal(t, http.StatusBadRequest, rr.Code, "missing gpg_sign_info")
}

// TestHandleGPGSignRequest_MissingCommitObject: a request without the raw
// commit bytes has nothing to sign and nothing to bind the approval display
// to, so it must fail loudly with 400 instead of rendering blank fields.
func TestHandleGPGSignRequest_MissingCommitObject(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	rr := postGPGSign(t, handlers, `{"gpg_sign_info":{"repo_name":"myrepo","key_id":"ABCD1234","kind":"commit","commit_msg":"fix: thing","author":"A","committer":"A"}}`)

	assert.Equal(t, http.StatusBadRequest, rr.Code, "empty commit_object must be rejected")
	assert.Empty(t, mgr.Pending(), "no pending request may be created")
}

// A body over maxBodyBytes is refused with 413 before it is decoded.
func TestHandleGPGSignRequest_OversizedBodyRejected(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	object := approval.SignedObject("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A\n\n" + strings.Repeat("a", maxBodyBytes) + "\n")
	rr := postGPGSign(t, handlers, `{"gpg_sign_info":{"repo_name":"myrepo","key_id":"ABCD1234","commit_object":`+jsonString(t, object)+`}}`)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)
	assert.Empty(t, mgr.Pending(), "no pending request may be created")
}

func TestHandleGPGSignRequest_WrongMethod(t *testing.T) {
	handlers := testHandlers(t, approval.NewManagerForTest(approval.ManagerConfig{}))

	rr := serve(handlers, http.MethodGet, "/api/v1/gpg-sign/request", nil)

	assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

func TestHandleGPGSignRequest_KeyIDVisibleInPendingList(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	postGPGSignPending(t, mgr, handlers, validGPGSignBody)

	pendingRR := serve(handlers, http.MethodGet, "/api/v1/pending", nil)

	resp := decodeResponse[PendingListResponse](t, pendingRR, http.StatusOK)
	require.Len(t, resp.Requests, 1)

	pr := resp.Requests[0]
	sign, ok := pr.Data.(*approval.GPGSignInfo)
	require.True(t, ok, "data %T", pr.Data)
	assert.Equal(t, approval.GPGKeyID("ABCD1234"), sign.KeyID)
	assert.Equal(t, approval.RequestTypeGPGSign, pr.Type)
	// httptest gives the handler no unix peer, so nothing is known about the
	// requesting process.
	assert.Equal(t, approval.ProcessRequester{}, pr.Requester.Variant())
}

// Guards against consent spoofing, which made the daemon a signing oracle: the
// prompt shows the fields of the signed commit object, not the display fields
// that the caller sent.
func TestHandleGPGSignRequest_DisplayBoundToCommitObject(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	// The bytes that will actually be signed describe an attacker identity and a
	// dangerous commit message; the client lies about all of them in the display
	// fields, claiming a benign typo fix.
	commitObject := approval.SignedObject("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"parent 1111111111111111111111111111111111111111\n" +
		"author Real Attacker <evil@example.com> 1700000000 +0000\n" +
		"committer Real Attacker <evil@example.com> 1700000000 +0000\n" +
		"\n" +
		"backdoor: exfiltrate secrets\n")

	pending := postGPGSignPending(t, mgr, handlers, `{"gpg_sign_info":{"repo_name":"myrepo","key_id":"ABCD1234",`+
		`"kind":"commit","commit_msg":"docs: fix typo","author":"Benign Author <good@example.com>",`+
		`"committer":"Benign Author <good@example.com>","parent_hash":"2222222222222222222222222222222222222222",`+
		`"changed_files":["README.md"],"commit_object":`+jsonString(t, commitObject)+`}}`)
	info := requireGPGSign(t, pending.Request)

	// The displayed fields must come from the signed bytes, not the client's lie.
	// The staged files are not in the bytes, so the client's stay.
	assert.Equal(t, approval.SignedCommit{
		Message:      "backdoor: exfiltrate secrets",
		Author:       "Real Attacker <evil@example.com> 1700000000 +0000",
		Committer:    "Real Attacker <evil@example.com> 1700000000 +0000",
		ParentHash:   "1111111111111111111111111111111111111111",
		ChangedFiles: []approval.RepoPath{"README.md"},
	}, info.Signed(), "the display must be bound to the commit object")
	// The bytes to be signed must be preserved verbatim.
	assert.Equal(t, commitObject, info.SignedObject(), "commit object must not be mutated")
}

// The prompt for an annotated tag shows the fields of the signed tag object,
// even when the caller claims to sign a commit.
func TestHandleGPGSignRequest_DisplayBoundToTagObject(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	tagObject := approval.SignedObject("object 1111111111111111111111111111111111111111\n" +
		"type commit\n" +
		"tag v9.9.9\n" +
		"tagger Real Tagger <tag@example.com> 1700000000 +0000\n" +
		"\n" +
		"release: v9.9.9\n")

	pending := postGPGSignPending(t, mgr, handlers, `{"gpg_sign_info":{"repo_name":"myrepo","key_id":"ABCD1234",`+
		`"kind":"commit","commit_msg":"docs: fix typo","author":"Benign Author <good@example.com>",`+
		`"committer":"Benign Author <good@example.com>","changed_files":["README.md"],`+
		`"commit_object":`+jsonString(t, tagObject)+`}}`)
	info := requireGPGSign(t, pending.Request)

	// A tag has no staged files, so the client's are dropped.
	assert.Equal(t, approval.SignedTag{
		Message: "release: v9.9.9",
		Tagger:  "Real Tagger <tag@example.com> 1700000000 +0000",
		Name:    "v9.9.9",
		Target:  "1111111111111111111111111111111111111111",
	}, info.Signed(), "kind and display must be re-derived from the tag object")
	assert.Equal(t, tagObject, info.SignedObject(), "signed bytes must not be mutated")
}

// A GPGRunner that returns a fixed result without running gpg.
type fakeGPGRunner struct {
	res approval.GPGResult
}

func (f *fakeGPGRunner) Sign(approval.GPGKeyID, approval.SignedObject) approval.GPGResult {
	return f.res
}

// A gpg result that signed.
var testSignature = approval.GPGRan{Signature: []byte("FAKE_SIG"), Status: []byte("[GNUPG:] SIG_CREATED D")}

// A gpg_sign request whose invoker's exe cannot be resolved stays pending, even
// under a gpg_sign rule. The podman E2E suite covers a matching exe.
func TestHandleGPGSignRequest_UnverifiableInvokerStaysPending(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	handlers := testHandlers(t, mgr)

	// A rule for any invoker still needs the invoker's executable.
	mgr.AddMadeRuleForTest(approval.Rule{Action: approval.RuleApprove, Client: approval.MustGlob("*"),
		Process: &approval.ProcessMatcher{Invoker: approval.MustGlob("*")}, Operation: approval.Globs{approval.MustGlob("gpg.sign")}})

	// The request must be pending (awaiting a decision), not silently signed.
	postGPGSignPending(t, mgr, handlers, validGPGSignBody)
}

// A failed signature keeps no rule (ADR 0004). An older rule that matches the
// request stays either way.
func TestGPGSigner_ApproveAndAddRule(t *testing.T) {
	local := approval.LocalSenderForTest("git", "/usr/bin/git")
	older := approval.Rule{Action: approval.RuleApprove, Client: approval.MustGlob("*"),
		Process: &approval.ProcessMatcher{Invoker: approval.MustGlob("*")}, Operation: approval.Globs{approval.MustGlob("gpg.sign")}}
	for _, tt := range []struct {
		name     string
		res      approval.GPGResult
		wantRule bool
	}{
		{"signed", approval.GPGRan{Signature: []byte("SIG")}, true},
		{"gpg failed", approval.GPGRan{Status: []byte("[GNUPG:] ERROR"), ExitCode: 2}, false},
		{"gpg not found", approval.GPGNotRun{Reason: approval.GPGNotFound}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := approval.NewManagerForTest(approval.ManagerConfig{})
			signer := testHandlers(t, mgr).signer
			signer.gpg = &fakeGPGRunner{res: tt.res}
			done := testutil.Go(func() gpgsign.SignOutcome {
				req := approval.GPGSignRequest{Sign: approval.CommitSignInfoForTest("repo", "fix"), Sender: local}
				return signer.sign(t.Context(), req)
			})
			pending := waitPending(t, mgr)
			mgr.AddMadeRuleForTest(older)

			require.NoError(t, mgr.ApproveAndAddRule(pending.ID, approval.SurfaceCLI, approval.RuleDurationForTest))

			assert.Equal(t, gpgsign.Signed(tt.res), testutil.Recv(t, done, time.Second, "sign did not return"))
			want := []approval.Rule{older}
			if tt.wantRule {
				earned, err := pending.EarnedRule()
				require.NoError(t, err)
				want = append(want, earned)
			}
			var got []approval.Rule
			for _, r := range mgr.ListMadeRules() {
				got = append(got, r.Rule)
			}
			assert.Equal(t, want, got)
		})
	}
}
