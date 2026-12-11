package approval

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

func signInfo(t *testing.T, object string, staged ...RepoPath) *GPGSignInfo {
	t.Helper()
	info, err := NewGPGSignInfo(SignedObject(object), "myrepo", "ABCD1234", StagedChange{Files: staged})
	require.NoError(t, err)
	return info
}

func TestText(t *testing.T) {
	login := dbustypes.CollectionName("login")
	item := SecretObject{
		Path: "/org/freedesktop/secrets/collection/login/42", Collection: &login, Label: "MySecret",
		Attributes: dbustypes.Attributes{"user": "alice", "service": "ssh"},
	}
	other := SecretObject{Path: "/org/freedesktop/secrets/collection/login/43", Collection: &login, Label: "Other"}
	mainUpdate := strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " refs/heads/main"
	tagUpdate := strings.Repeat("b", 40) + " " + strings.Repeat("c", 40) + " refs/tags/v1"

	tests := []struct {
		name    string
		payload Payload
		want    rendered
	}{
		{
			name:    "one item, its attributes sorted by key",
			payload: GetSecretPayload{Objects: SecretObjects{item}},
			want:    rendered{"Read secret", "MySecret", "Collection: login\nAttributes: service=ssh, user=alice"},
		},
		{
			name:    "several items",
			payload: UnlockPayload{Objects: SecretObjects{item, other}},
			want:    rendered{"Unlock", "2 items", "Collection: login\nMySecret (service=ssh, user=alice)\nOther"},
		},
		{
			name:    "more items than a description has lines",
			payload: UnlockPayload{Objects: SecretObjects{other, other, other, other, other, other}},
			want:    rendered{"Unlock", "6 items", "Collection: login\nOther\nOther\nOther\n… 3 more"},
		},
		{
			name:    "an item outside any collection",
			payload: DeletePayload{Object: SecretObject{Path: "/org/x", Label: "pw"}},
			want:    rendered{"Delete secret", "pw", ""},
		},
		{
			name:    "a search for attributes",
			payload: SearchPayload{Attributes: dbustypes.Attributes{"service": "gh"}},
			want:    rendered{"Search secrets", "service=gh", ""},
		},
		{
			name:    "a search for every item",
			payload: SearchPayload{},
			want:    rendered{"Search secrets", "", "Searches every item."},
		},
		{
			name:    "an SSH key with a comment",
			payload: SSHSignPayload{Fingerprint: "SHA256:a", Comment: "me@laptop", Destination: "github.com"},
			want:    rendered{"SSH sign", "me@laptop", "Key: SHA256:a\nHost: github.com"},
		},
		{
			name:    "an SSH key without a comment",
			payload: SSHSignPayload{Fingerprint: "SHA256:a"},
			want:    rendered{"SSH sign", "SHA256:a", ""},
		},
		{
			name: "a commit, whose committer differs from its author",
			payload: signInfo(t,
				"tree 0\nparent deadbeef\nauthor Alice <a@x> 1 +0000\ncommitter Bob <b@x> 1 +0000\n\nfix: correct typo\n\nLonger description here.\n",
				"main.go", "go.sum"),
			want: rendered{"Sign commit", "myrepo", "fix: correct typo\n2 files changed, 0 insertions(+), 0 deletions(-)"},
		},
		{
			name:    "an annotated tag",
			payload: signInfo(t, "object def\ntype commit\ntag v1.0\ntagger Alice <a@x>\n\nv1\n"),
			want:    rendered{"Sign tag", "myrepo", "v1\nTag: v1.0\nTagger: Alice <a@x>"},
		},
		{
			name: "a push certificate whose ref updates hold whole hashes",
			payload: signInfo(t, "certificate version 0.1\npusher Alice <a@x>\npushee https://x/r.git\n\n"+
				mainUpdate+"\n"+tagUpdate+"\n"),
			want: rendered{"Sign push", "myrepo", "Pushee: https://x/r.git\nPusher: Alice <a@x>\n" + mainUpdate + "\n" + tagUpdate},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text := TextForTest(tt.payload)
			assert.Equal(t, tt.want, rendered{text.Action.String(), text.Target.String(), text.Description.String()})
		})
	}
}

// A request's action, target and description as a person reads them.
type rendered struct{ action, target, description string }

// An action and a target are one line each, cut to their bounds.
func TestActionAndTargetBounds(t *testing.T) {
	assert.Equal(t, strings.Repeat("a", maxActionRunes-1)+"…", NewAction(strings.Repeat("a", 50)).String())
	assert.Equal(t, "o "+strings.Repeat("b", maxTargetRunes-3)+"…", NewTargetName("o\n"+strings.Repeat("b", 90)).String())
}

// A line added to a description is cut to maxLineRunes at a character. A description travels as text of at most
// maxDescriptionLines lines, bounded again when read back.
func TestDescription(t *testing.T) {
	var d Description
	d.line("a" + strings.Repeat("ж", maxLineRunes))
	require.True(t, utf8.ValidString(d.String()), "line %q is not valid UTF-8", d.String())
	assert.Equal(t, maxLineRunes, utf8.RuneCountInString(d.String()))

	d = Description{}
	d.line("label\nwith\r\nbreaks")
	assert.Equal(t, "label with breaks", d.String())

	d = Description{}
	d.line(" \n")
	assert.True(t, d.IsZero(), "blank line added %q", d.String())

	d = DescriptionOf("a\n\n b \nc\nd\ne\nf")
	data, err := json.Marshal(d)
	require.NoError(t, err)
	assert.JSONEq(t, `"a\nb\nc\nd\n… 2 more"`, string(data))

	var back Description
	require.NoError(t, json.Unmarshal([]byte(`"Author: A\n\n`+strings.Repeat("y", 120)+`"`), &back))
	assert.Equal(t, "Author: A\n"+strings.Repeat("y", maxLineRunes-1)+"…", back.String())

	data, err = json.Marshal(Description{})
	require.NoError(t, err)
	assert.Equal(t, `""`, string(data))
}

// An HTTP URL's endpoint keeps the escaped path and drops what can carry a secret.
func TestHTTPURLEndpoint(t *testing.T) {
	u := HTTPURLForTest("https://bob:pw@api.example.com:8443/a%2Fb/c?token=secret#frag")
	assert.Equal(t, "https://api.example.com:8443/a%2Fb/c", u.Endpoint())
}

// A commit's default description reads its staged change as git diff
// --shortstat writes it.
func TestCommitShortstat(t *testing.T) {
	files := func(n int) []RepoPath { return make([]RepoPath, n) }
	for _, tc := range []struct {
		change StagedChange
		want   string
	}{
		{StagedChange{files(3), DiffStat{61, 46}}, "3 files changed, 61 insertions(+), 46 deletions(-)"},
		{StagedChange{files(1), DiffStat{1, 1}}, "1 file changed, 1 insertion(+), 1 deletion(-)"},
		{StagedChange{files(2), DiffStat{5, 0}}, "2 files changed, 5 insertions(+)"},
		{StagedChange{files(1), DiffStat{0, 4}}, "1 file changed, 4 deletions(-)"},
		{StagedChange{files(1), DiffStat{}}, "1 file changed, 0 insertions(+), 0 deletions(-)"},
		{StagedChange{}, ""},
	} {
		info, err := NewGPGSignInfo(SignedObject("tree 0\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nfix\n"), "repo", "KEY", tc.change)
		require.NoError(t, err)
		assert.Equal(t, strings.TrimSpace("fix\n"+tc.want), TextForTest(info).Description.String())
	}
}
