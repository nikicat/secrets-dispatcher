package httpproxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

var (
	zeroHash = strings.Repeat("0", 40)
	hashA    = strings.Repeat("a", 40)
	hashB    = strings.Repeat("b", 64)
)

func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// Returns the pkt-line of the command that updates the ref from one object to
// another.
func command(from, to, ref string) string { return pktLine(from + " " + to + " " + ref + "\n") }

// A git push's body gives the refs that it updates. A command list that does
// not parse is refused.
func TestGitPushIsDecoded(t *testing.T) {
	body := command(zeroHash, hashA, "refs/heads/main\x00report-status side-band-64k") +
		command(hashA, hashB, "refs/tags/v1") + "0000PACK..."
	want := refUpdates{
		{Ref: "refs/heads/main", Old: approval.ObjectHash(zeroHash), New: approval.ObjectHash(hashA)},
		{Ref: "refs/tags/v1", Old: approval.ObjectHash(hashA), New: approval.ObjectHash(hashB)},
	}
	got, err := readRefUpdates(strings.NewReader(body))
	require.NoError(t, err)
	assert.Equal(t, want, got)

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write([]byte(body)) //nolint:errcheck // a bytes.Buffer
	require.NoError(t, zw.Close())
	encoded := func(coding string) httpRequest {
		return httpRequest{Request: &http.Request{Header: http.Header{"Content-Encoding": {coding}}}, body: zipped.Bytes()}
	}
	got, err = readPush(encoded("gzip"))
	require.NoError(t, err)
	assert.Equal(t, want, got)
	_, err = readPush(encoded("br"))
	assert.Error(t, err, "an unknown encoding")

	for why, body := range map[string]string{
		"no flush":         command(zeroHash, hashA, "refs/heads/main"),
		"no command":       "0000",
		"a signed push":    pktLine("push-cert\x00report-status\n") + "0000",
		"a bad hash":       command("x", hashA, "refs/heads/main") + "0000",
		"a short ref name": command(zeroHash, hashA, "main") + "0000",
	} {
		_, err := readRefUpdates(strings.NewReader(body))
		assert.Error(t, err, why)
	}
}

// A push runs the first push operation whose URL pattern matches it. Its refs
// follow the path's parameters as the ref parameter, and it shows each ref's
// old and new objects. A git request never runs a plain operation.
func TestGitPushRunsAnOperation(t *testing.T) {
	ops := mustOperations(`
- {name: git.push, request: {path: "/{owner}/{repo}/git-receive-pack", git: push}}
- {name: post, request: {method: POST, path: "/{owner}/{repo}/git-upload-pack"}}
`)
	body := command(zeroHash, hashA, "refs/heads/main") + "0000"
	invs, err := run(t, ops, "POST", "https://github.com/alice/x.git/git-receive-pack", "", body)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	assert.Equal(t, approval.OperationName("git.push"), invs[0].op.Name)
	assert.Equal(t, approval.Params{
		{Name: "owner", Values: []string{"alice"}}, {Name: "repo", Values: []string{"x.git"}},
		{Name: approval.ParamRef, Values: []string{"refs/heads/main"}},
	}, invs[0].params)
	require.Len(t, invs[0].shown, 1)
	assert.JSONEq(t, `[{"ref":"refs/heads/main","old":"`+zeroHash+`","new":"`+hashA+`"}]`, string(invs[0].shown[0].Value))

	_, err = run(t, ops, "POST", "https://github.com/alice/x.git/git-upload-pack", "", "0000")
	assert.ErrorAs(t, err, &noOperationError{}, "a fetch is no push, and no plain POST")
	_, err = run(t, ops, "POST", "https://github.com/alice/x.git/git-receive-pack", "", "0000")
	assert.NotErrorAs(t, err, &noOperationError{}, "a push that does not decode")
	assert.Error(t, err)
}
