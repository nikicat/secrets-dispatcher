package httpproxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A body that graphQLBody writes reads back the same, and an empty operation
// name is left out.
func TestGraphQLBodyRoundTrips(t *testing.T) {
	for _, b := range []graphQLBody{
		{query: "query Q($id: ID!) { node(id: $id) { id } }", operationName: "Q", variables: map[string]any{"id": "R_1"}},
		{query: "{ viewer { login } }", variables: map[string]any{}},
	} {
		data, err := json.Marshal(b)
		require.NoError(t, err)
		got, err := parseGraphQLBody(data)
		require.NoError(t, err)
		assert.Equal(t, b, got)
		assert.Equal(t, b.operationName != "", strings.Contains(string(data), "operationName"))
	}
}

// A GraphQL request selects the root fields of the operation that it runs,
// each with its arguments, variables filled in. A body that the server would
// not run as one operation does not decode.
func TestGraphQLRootFields(t *testing.T) {
	graphQL := func(body string) ([]rootField, error) { return rootFields([]byte(body)) }

	got, err := graphQL(`{"query":"mutation AddComment($in: AddCommentInput!) { addComment(input: $in) { id } x: viewer { login } }","variables":{"in":{"body":"hi","n":12345678901234567890}}}`)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, graphQLMutation, got[0].opType)
	assert.Equal(t, graphQLFieldName("addComment"), got[0].field)
	assert.JSONEq(t, `{"input":{"body":"hi","n":12345678901234567890}}`, string(got[0].args))
	assert.Equal(t, graphQLFieldName("viewer"), got[1].field, "an alias names the same field")

	got, err = graphQL(`{"query":"query($n: Int = 3) { repos(first: $n, owner: \"alice\") }","variables":null}`)
	require.NoError(t, err)
	assert.JSONEq(t, `{"first":3,"owner":"alice"}`, string(got[0].args), "a variable's default")

	two := `query A { a } mutation B { b }`
	got, err = graphQL(fmt.Sprintf(`{"query":%q,"operationName":"B"}`, two))
	require.NoError(t, err)
	assert.Equal(t, []rootField{{graphQLMutation, "b", []byte("{}")}}, got)

	for body, why := range map[string]string{
		fmt.Sprintf(`{"query":%q}`, two):                     "two operations and no name",
		fmt.Sprintf(`{"query":%q,"operationName":"C"}`, two): "no such operation",
		`{"Query":"{ a }"}`:                                  "keys are case-sensitive",
		`{"query":"mutation {"}`:                             "does not parse",
		`[{"query":"{ a }"}]`:                                "a batch",
		`{"query":"{ ...F } fragment F on Query { a }"}`:     "a fragment at the root",
	} {
		_, err := graphQL(body)
		assert.Error(t, err, why)
	}
}

// A GraphQL request runs, for each root field, the first operation that
// covers the field, and shows the fields of its arguments. A request with a
// root field that no operation covers runs nothing, and a plain operation
// never covers a GraphQL request.
func TestGraphQLRunsOperations(t *testing.T) {
	ops := mustOperations(`
- {name: issues.addComment, request: {host: api.github.com, graphql: {mutation: addComment}}, show: [input.body]}
- {name: read, request: {graphql: {query: "*"}}}
- {name: graphql.post, request: {method: POST, path: /graphql}}
`)
	post := func(query string) ([]invocation, error) {
		return run(t, ops, "POST", "https://api.github.com/graphql", "application/json", graphQLRequest(t, query))
	}

	invs, err := post(`mutation { addComment(input: {body: "hi"}) { id } }`)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	assert.Equal(t, OperationName("issues.addComment"), invs[0].op.Name)
	assert.Equal(t, approval.ShownFields{{Path: "input.body", Value: []byte(`"hi"`)}}, invs[0].shown)

	invs, err = post(`{ viewer { login } repo { id } }`)
	require.NoError(t, err)
	require.Len(t, invs, 2, "one per root field")
	assert.Equal(t, OperationName("read"), invs[1].op.Name)

	_, err = post(`mutation { deleteRepository(id: 1) }`)
	var none noOperationError
	require.ErrorAs(t, err, &none)
	assert.Equal(t, "no operation matches GraphQL mutation deleteRepository /graphql", none.Error())

	_, err = run(t, ops, "POST", "https://api.github.com/graphql", "application/graphql", "{ a }")
	assert.Error(t, err, "a body that is no JSON")
	assert.NotErrorAs(t, err, &noOperationError{})
}

// Returns the JSON body of a GraphQL request that runs the query.
func graphQLRequest(t *testing.T, query string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"query": query})
	require.NoError(t, err)
	return string(b)
}
