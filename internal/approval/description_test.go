package approval

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

func signInfoForDescription(t *testing.T, object string, staged ...RepoPath) *GPGSignInfo {
	t.Helper()
	info, err := NewGPGSignInfo(SignedObject(object), "myrepo", "ABCD1234", ListedFiles(staged))
	require.NoError(t, err)
	return info
}

func TestDescription(t *testing.T) {
	login := dbustypes.CollectionName("login")
	item := SecretObject{
		Path: "/org/freedesktop/secrets/collection/login/42", Collection: &login, Label: "MySecret",
		Attributes: dbustypes.Attributes{"user": "alice", "service": "ssh"},
	}
	other := SecretObject{Path: "/org/freedesktop/secrets/collection/login/43", Collection: &login, Label: "Other"}

	tests := []struct {
		name    string
		payload Payload
		want    string
	}{
		{
			name:    "one item, its attributes sorted by key",
			payload: GetSecretPayload{Objects: SecretObjects{item}},
			want:    "Collection: login\nAttributes: service=ssh, user=alice",
		},
		{
			name:    "several items",
			payload: UnlockPayload{Objects: SecretObjects{item, other}},
			want:    "Collection: login\nMySecret (service=ssh, user=alice)\nOther",
		},
		{
			name:    "more items than a description has lines",
			payload: UnlockPayload{Objects: SecretObjects{other, other, other, other, other, other}},
			want:    "Collection: login\nOther\nOther\nOther\n… 3 more",
		},
		{
			name:    "an item outside any collection",
			payload: DeletePayload{Object: SecretObject{Path: "/org/x", Label: "pw"}},
			want:    "",
		},
		{
			name: "an HTTP request with a shown field",
			payload: HTTPRequestPayload{
				Op:         "github.issues.comment",
				Parameters: Params{{Name: "owner", Values: []string{"alice"}}},
				Shown:      ShownFields{{Path: "body", Value: []byte(`"hi\n there"`)}, {Path: "labels", Value: []byte(`["a"]`)}},
			},
			want: "body: hi there\nlabels: [\"a\"]",
		},
		{
			name: "an HTTP request with its operation's description",
			payload: HTTPRequestPayload{
				Op:    "github.issues.comment",
				Shown: ShownFields{{Path: "body", Value: []byte(`"hi"`)}},
				Text:  OperationText{Description: "Comment:\n\nhi"},
			},
			want: "Comment:\nhi",
		},
		{
			name:    "a search for attributes, which the summary names",
			payload: SearchPayload{Attributes: dbustypes.Attributes{"service": "gh"}},
			want:    "",
		},
		{
			name:    "a search for every item",
			payload: SearchPayload{},
			want:    "Searches every item.",
		},
		{
			name:    "an SSH key with a comment, which the summary shows",
			payload: SSHSignPayload{Fingerprint: "SHA256:a", Comment: "me@laptop", Destination: "github.com"},
			want:    "Key: SHA256:a",
		},
		{
			name:    "an SSH key without a comment, whose fingerprint the summary shows",
			payload: SSHSignPayload{Fingerprint: "SHA256:a", Destination: "github.com"},
			want:    "",
		},
		{
			name: "a commit, whose committer differs from its author",
			payload: signInfoForDescription(t,
				"tree 0\nparent deadbeef\nauthor Alice <a@x> 1 +0000\ncommitter Bob <b@x> 1 +0000\n\nfix: correct typo\n\nLonger description here.\n",
				"main.go", "go.sum"),
			want: "Author: Alice <a@x> 1 +0000\nCommitter: Bob <b@x> 1 +0000\nFiles (2): main.go, go.sum",
		},
		{
			name:    "a commit whose subject the summary cuts",
			payload: signInfoForDescription(t, "tree 0\nauthor Alice <a@x>\ncommitter Alice <a@x>\n\n"+strings.Repeat("x", maxSummaryRunes)+"\n"),
			want:    strings.Repeat("x", maxSummaryRunes) + "\nAuthor: Alice <a@x>",
		},
		{
			name:    "a commit whose short subject the summary cuts after a long repo name",
			payload: CommitSignInfoForTest(RepoName(strings.Repeat("r", maxSummaryRunes-10)), "fix: correct typo"),
			want:    "fix: correct typo\nAuthor: A <a@x> 1 +0000",
		},
		{
			name:    "an annotated tag",
			payload: signInfoForDescription(t, "object def\ntype commit\ntag v1.0\ntagger Alice <a@x>\n\nv1\n"),
			want:    "Tag: v1.0\nTagger: Alice <a@x>",
		},
		{
			name:    "a push certificate",
			payload: signInfoForDescription(t, "certificate version 0.1\npusher Alice <a@x>\npushee https://x/r.git\n\n0 1 refs/heads/main\n"),
			want:    "Pushee: https://x/r.git\nPusher: Alice <a@x>\n0 1 refs/heads/main",
		},
		{
			name: "a push certificate whose ref updates hold whole hashes",
			payload: signInfoForDescription(t, "certificate version 0.1\npusher Alice <a@x>\npushee https://x/r.git\n\n"+
				strings.Repeat("0", 40)+" "+strings.Repeat("a", 40)+" refs/heads/main\n"+
				strings.Repeat("b", 40)+" "+strings.Repeat("c", 40)+" refs/tags/v1\n"),
			want: "Pushee: https://x/r.git\nPusher: Alice <a@x>\n" +
				strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " refs/heads/main\n" +
				strings.Repeat("b", 40) + " " + strings.Repeat("c", 40) + " refs/tags/v1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.payload.Description())
		})
	}
}

// An HTTP request's summary is its operation and its parameters.
func TestHTTPSummary(t *testing.T) {
	p := HTTPRequestPayload{Op: "github.repos.get", Parameters: Params{
		{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x"}},
	}}
	assert.Equal(t, "github.repos.get owner=alice repo=x", p.Summary())
}

// An HTTP request that runs no operation is summed up by its method and endpoint.
func TestHTTPSummaryRunsNoOperation(t *testing.T) {
	tests := []struct{ url, want string }{
		{"https://api.github.com/repos/alice/x", "DELETE https://api.github.com/repos/alice/x"},
		{"https://bob:pw@api.github.com/repos/alice/x?token=secret#frag", "DELETE https://api.github.com/repos/alice/x"},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			p := HTTPRequestPayload{Method: "DELETE", URL: HTTPURLForTest(tt.url), Draft: &HTTPDraft{Operation: "op", Rule: "rule"}}
			assert.Equal(t, tt.want, p.Summary())
		})
	}
}

// An HTTP URL's endpoint keeps the escaped path and drops what can carry a secret.
func TestHTTPURLEndpoint(t *testing.T) {
	u := HTTPURLForTest("https://bob:pw@api.example.com:8443/a%2Fb/c?token=secret#frag")
	assert.Equal(t, "https://api.example.com:8443/a%2Fb/c", u.Endpoint())
}
