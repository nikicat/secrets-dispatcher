package approval

import (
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
			want: "Collection: login\n" +
				"Item: MySecret\n" +
				"Path: /org/freedesktop/secrets/collection/login/42\n" +
				"Attributes:\n" +
				"  service: ssh\n" +
				"  user: alice",
		},
		{
			name:    "several items",
			payload: UnlockPayload{Objects: SecretObjects{item, other}},
			want: "Collection: login\n" +
				"Items (2):\n" +
				"  MySecret  /org/freedesktop/secrets/collection/login/42\n" +
				"    Attributes:\n" +
				"      service: ssh\n" +
				"      user: alice\n" +
				"  Other  /org/freedesktop/secrets/collection/login/43",
		},
		{
			name:    "an item outside any collection",
			payload: DeletePayload{Object: SecretObject{Path: "/org/x", Label: "pw"}},
			want:    "Item: pw\nPath: /org/x",
		},
		{
			name: "an HTTP request with its parameters and a shown field",
			payload: HTTPRequestPayload{
				Op:         "github.issues.comment",
				PathParams: Params{{Name: "owner", Values: []string{"alice"}}, {Name: "number", Values: []string{"12"}}},
				Shown:      []ShownField{{Path: "body", Value: []byte(`"hi"`)}},
				Method:     "POST", URL: HTTPURLForTest("https://api.github.com/repos/alice/x/issues/12/comments"),
			},
			want: "Operation: github.issues.comment\n" +
				"owner: alice\n" +
				"number: 12\n" +
				"body:\n" +
				"  \"hi\"\n" +
				"Request: POST https://api.github.com/repos/alice/x/issues/12/comments",
		},
		{
			name: "a GraphQL request",
			payload: HTTPRequestPayload{
				Op:     "github.graphql",
				Method: "POST", URL: HTTPURLForTest("https://api.github.com/graphql"),
				Decoded: GraphQLOperation{Type: GraphQLMutation, Name: "AddComment", Variables: []byte(`{"body":"hi"}`)},
			},
			want: "Operation: github.graphql\n" +
				"Request: POST https://api.github.com/graphql\n" +
				"GraphQL: mutation AddComment\n" +
				"Variables:\n" +
				"  {\n" +
				"    \"body\": \"hi\"\n" +
				"  }",
		},
		{
			name: "a git push",
			payload: HTTPRequestPayload{
				Op:     "github.git.push",
				Method: "POST", URL: HTTPURLForTest("https://github.com/alice/x.git/git-receive-pack"),
				Decoded: GitPush{{Ref: "refs/heads/main", Old: "a1", New: "b2"}},
			},
			want: "Operation: github.git.push\n" +
				"Request: POST https://github.com/alice/x.git/git-receive-pack\n" +
				"Ref updates:\n" +
				"  a1 b2 refs/heads/main",
		},
		{
			name:    "a search for attributes",
			payload: SearchPayload{Attributes: dbustypes.Attributes{"service": "gh"}},
			want:    "Attributes:\n  service: gh",
		},
		{
			name:    "a search for every item",
			payload: SearchPayload{},
			want:    "Searches every item.",
		},
		{
			name:    "an SSH key with its host",
			payload: SSHSignPayload{Fingerprint: "SHA256:a", Comment: "me@laptop", Destination: "github.com"},
			want:    "Key: SHA256:a\nComment: me@laptop\nHost: github.com",
		},
		{
			name: "a commit, whose committer differs from its author",
			payload: signInfoForDescription(t,
				"tree 0\nparent deadbeef\nauthor Alice <a@x> 1 +0000\ncommitter Bob <b@x> 1 +0000\n\nfix: correct typo\n\nLonger description here.\n",
				"main.go", "go.sum"),
			want: "Repository: myrepo\n" +
				"Key: ABCD1234\n" +
				"Signing: commit\n" +
				"Author: Alice <a@x> 1 +0000\n" +
				"Committer: Bob <b@x> 1 +0000\n" +
				"Parent: deadbeef\n" +
				"\n" +
				"    fix: correct typo\n" +
				"\n" +
				"    Longer description here.\n" +
				"\n" +
				"Changed files (2):\n" +
				"  main.go\n" +
				"  go.sum",
		},
		{
			name:    "a commit by its own committer, with no parent",
			payload: signInfoForDescription(t, "tree 0\nauthor Alice <a@x>\ncommitter Alice <a@x>\n\nchore: bump\n", "VERSION"),
			want: "Repository: myrepo\n" +
				"Key: ABCD1234\n" +
				"Signing: commit\n" +
				"Author: Alice <a@x>\n" +
				"\n" +
				"    chore: bump\n" +
				"\n" +
				"Changed files (1):\n" +
				"  VERSION",
		},
		{
			name:    "an annotated tag",
			payload: signInfoForDescription(t, "object def\ntype commit\ntag v1.0\ntagger Alice <a@x>\n\nv1\n"),
			want: "Repository: myrepo\n" +
				"Key: ABCD1234\n" +
				"Signing: annotated tag\n" +
				"Tag: v1.0\n" +
				"Tagger: Alice <a@x>\n" +
				"Target: def\n" +
				"\n" +
				"    v1",
		},
		{
			name:    "a push certificate",
			payload: signInfoForDescription(t, "certificate version 0.1\npusher Alice <a@x>\npushee https://x/r.git\n\n0 1 refs/heads/main\n"),
			want: "Repository: myrepo\n" +
				"Key: ABCD1234\n" +
				"Signing: signed push\n" +
				"Pusher: Alice <a@x>\n" +
				"Pushee: https://x/r.git\n" +
				"Ref updates:\n" +
				"  0 1 refs/heads/main",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.payload.Description())
		})
	}
}

// An HTTP request's summary is its operation and its path parameters,
// with the GraphQL operation, or the pushed ref or how many refs a push
// updates.
func TestHTTPSummary(t *testing.T) {
	p := HTTPRequestPayload{Op: "github.repos.get", PathParams: Params{
		{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x"}},
	}}
	assert.Equal(t, "github.repos.get owner=alice repo=x", p.Summary())

	p = HTTPRequestPayload{Op: "github.graphql", Decoded: GraphQLOperation{Type: GraphQLQuery}}
	assert.Equal(t, "github.graphql query", p.Summary())

	p = HTTPRequestPayload{Op: "github.git.push", Decoded: GitPush{{Ref: "refs/heads/main"}}}
	assert.Equal(t, "github.git.push refs/heads/main", p.Summary())
	p.Decoded = GitPush{{Ref: "refs/heads/main"}, {Ref: "refs/tags/v1"}}
	assert.Equal(t, "github.git.push 2 refs", p.Summary())
}
