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

func decoded(t *testing.T, target, contentType, body string, header ...string) approval.HTTPRequestPayload {
	req, err := http.NewRequest("POST", target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	p, err := payloadOf(req, "github", Operation{}, nil)
	require.NoError(t, err)
	return p
}

// A GraphQL request shows its operation and variables. A body that the server
// would not run as one operation stays undecoded.
func TestGraphQLIsDecoded(t *testing.T) {
	const url = "https://api.github.com/graphql"
	graphQL := func(body string) approval.DecodedBody {
		return decoded(t, url, "application/json", body).Decoded
	}

	assert.Equal(t, approval.GraphQLOperation{Type: approval.GraphQLMutation, Name: "AddComment", Variables: []byte(`{"id":1}`)},
		graphQL(`{"query":"mutation AddComment($id: Int) { addComment(id: $id) { id } }","variables":{"id":1}}`))
	assert.Equal(t, approval.GraphQLOperation{Type: approval.GraphQLQuery}, graphQL(`{"query":"{ viewer { login } }","variables":null}`))

	two := `query A { a } mutation B { b }`
	assert.Equal(t, approval.GraphQLMutation, graphQL(fmt.Sprintf(`{"query":%q,"operationName":"B"}`, two)).(approval.GraphQLOperation).Type)
	assert.Nil(t, graphQL(fmt.Sprintf(`{"query":%q}`, two)), "two operations and no name")
	assert.Nil(t, graphQL(fmt.Sprintf(`{"query":%q,"operationName":"C"}`, two)), "no such operation")
	assert.Nil(t, graphQL(`{"Query":"{ a }"}`), "keys are case-sensitive")
	assert.Nil(t, graphQL(`{"query":"mutation {"}`), "does not parse")
	assert.Nil(t, graphQL(`[{"query":"{ a }"}]`), "a batch")

	assert.Nil(t, decoded(t, "https://api.github.com/search", "application/json", `{"query":"{ a }"}`).Decoded, "another path")
}

func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// A git push shows the refs it updates. A command list that does not parse
// leaves it undecoded.
func TestGitPushIsDecoded(t *testing.T) {
	const url = "https://github.com/alice/x.git/git-receive-pack"
	const ct = "application/x-git-receive-pack-request"
	zero, a, b := strings.Repeat("0", 40), strings.Repeat("a", 40), strings.Repeat("b", 64)
	body := pktLine(zero+" "+a+" refs/heads/main\x00report-status side-band-64k\n") +
		pktLine(a+" "+b+" refs/tags/v1\n") + "0000PACK..."
	want := approval.GitPush{
		{Ref: "refs/heads/main", Old: approval.ObjectHash(zero), New: approval.ObjectHash(a)},
		{Ref: "refs/tags/v1", Old: approval.ObjectHash(a), New: approval.ObjectHash(b)},
	}
	assert.Equal(t, want, decoded(t, url, ct, body).Decoded)

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write([]byte(body)) //nolint:errcheck // a bytes.Buffer
	require.NoError(t, zw.Close())
	assert.Equal(t, want, decoded(t, url, ct, zipped.String(), "Content-Encoding", "gzip").Decoded)

	assert.Nil(t, decoded(t, url, ct, body, "Content-Encoding", "br").Decoded, "an unknown encoding")
	assert.Nil(t, decoded(t, url, ct, pktLine(zero+" "+a+" refs/heads/main\n")).Decoded, "no flush")
	assert.Nil(t, decoded(t, url, ct, "0000").Decoded, "no command")
	assert.Nil(t, decoded(t, url, ct, pktLine("push-cert\x00report-status\n")+"0000").Decoded, "a signed push")
	assert.Nil(t, decoded(t, url, ct, pktLine("x "+a+" refs/heads/main\n")+"0000").Decoded, "a bad hash")
	assert.Nil(t, decoded(t, "https://github.com/alice/x.git/git-upload-pack", ct, body).Decoded, "another path")
}
