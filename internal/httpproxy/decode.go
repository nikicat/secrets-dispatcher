package httpproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The path suffixes that the servers of GraphQL and of git pushes dispatch on.
const (
	graphQLPath     = "/graphql"
	receivePackPath = "/git-receive-pack"
)

// The protocol decoders of ADR 0014. Each knows its requests by the path that
// the server dispatches on, so a body shaped like the protocol's on another path
// is not decoded. A decoder that cannot read a body leaves the request
// undecoded, and a rule on the parameters it would read then matches nothing.

// Returns the operation that a GraphQL request at a path ending in /graphql
// runs, or nil (GraphQL over HTTP). The body is as bodyJSON returns it.
func graphQLOperation(path string, body json.RawMessage) *approval.GraphQLOperation {
	if !strings.HasSuffix(path, graphQLPath) {
		return nil
	}
	// A map, since a struct would take "Query" for "query" and the server would
	// not.
	var fields map[string]json.RawMessage
	var query, name string
	if json.Unmarshal(body, &fields) != nil || json.Unmarshal(fields["query"], &query) != nil {
		return nil
	}
	if raw, ok := fields["operationName"]; ok && json.Unmarshal(raw, &name) != nil {
		return nil
	}
	doc, err := parser.ParseQuery(&ast.Source{Input: query})
	if err != nil || name == "" && len(doc.Operations) != 1 {
		return nil
	}
	op := doc.Operations.ForName(name)
	if op == nil {
		return nil
	}
	vars := fields["variables"]
	if string(vars) == "null" {
		vars = nil
	}
	return &approval.GraphQLOperation{
		Type: approval.GraphQLOperationType(op.Operation), Name: approval.GraphQLOperationName(op.Name), Variables: vars,
	}
}

// Returns what a decoder reads in the request's body, or nil. The JSON body is
// as bodyJSON returns it.
func decode(req *http.Request, body []byte, asJSON json.RawMessage) approval.DecodedBody {
	if op := graphQLOperation(req.URL.Path, asJSON); op != nil {
		return *op
	}
	if refs := gitPushRefs(req, body); refs != nil {
		return refs
	}
	return nil
}

// Returns the refs that a git-receive-pack request updates, or nil when its
// command list does not parse or is empty (gitprotocol-pack(5)). A signed
// push is not decoded.
func gitPushRefs(req *http.Request, body []byte) approval.GitPush {
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, receivePackPath) {
		return nil
	}
	var r io.Reader = bytes.NewReader(body)
	switch req.Header.Get("Content-Encoding") {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil
		}
		r = zr
	default:
		return nil
	}
	var refs approval.GitPush
	for {
		line, ok := readPktLine(r)
		switch {
		case !ok:
			return nil
		case line == nil:
			return refs
		case bytes.HasPrefix(line, []byte("shallow ")):
			continue
		}
		// The first command carries the capabilities after a NUL.
		cmd, _, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
		update, ok := parseRefUpdate(string(cmd))
		if !ok {
			return nil
		}
		refs = append(refs, update)
	}
}

// Returns the update that a command spells as "<old> <new> <ref>", or false.
func parseRefUpdate(cmd string) (approval.GitRefUpdate, bool) {
	oldHash, rest, _ := strings.Cut(cmd, " ")
	newHash, ref, _ := strings.Cut(rest, " ")
	from, fromOK := approval.ParseObjectHash(oldHash)
	to, toOK := approval.ParseObjectHash(newHash)
	if !fromOK || !toOK || ref == "" || strings.Contains(ref, " ") {
		return approval.GitRefUpdate{}, false
	}
	return approval.GitRefUpdate{Ref: approval.GitRefName(ref), Old: from, New: to}, true
}

// Returns the next pkt-line's data, or nil for a flush-pkt. False when the
// input ends or holds no pkt-line.
func readPktLine(r io.Reader) ([]byte, bool) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, false
	}
	n, err := strconv.ParseUint(string(size[:]), 16, 16)
	switch {
	case err != nil || n == 1 || n == 2 || n == 3:
		return nil, false
	case n == 0:
		return nil, true
	}
	data := make([]byte, n-4)
	if _, err := io.ReadFull(r, data); err != nil || n == 4 {
		return nil, false
	}
	return data, true
}
