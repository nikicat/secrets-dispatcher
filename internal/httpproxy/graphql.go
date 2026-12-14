package httpproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

var _ protocol = (*graphQLProtocol)(nil)
var _ urlMatcher = graphQLOperation{}
var _ requestPattern = graphQLPattern{}

// GraphQL over HTTP. A document runs one operation per root field that it
// selects (ADR 0019).
type graphQLProtocol struct {
	ops []graphQLOperation
}

// Matches one GraphQL root field by its operation type and a glob on its
// name, such as {mutation: addComment} (ADR 0019).
type graphQLPattern struct {
	opType graphQLOperationType
	field  approval.Glob
}

func (p graphQLPattern) MarshalYAML() (any, error) {
	return map[graphQLOperationType]approval.Glob{p.opType: p.field}, nil
}

// Errors when the value does not map one operation type to a glob.
func (p *graphQLPattern) UnmarshalYAML(unmarshal func(any) error) error {
	var spec map[graphQLOperationType]approval.Glob
	if err := unmarshal(&spec); err != nil {
		return err
	}
	if len(spec) != 1 {
		return errors.New("graphql must name one operation type")
	}
	for opType, field := range spec {
		*p = graphQLPattern{opType, field}
	}
	return nil
}

func (graphQLPattern) checkURL(urlPattern) error { return nil }

func (p graphQLPattern) addTo(s protocolSet, o servedOperation) {
	s.graphQL.ops = append(s.graphQL.ops, graphQLOperation{o, p})
}

func (p graphQLPattern) setIn(w *requestWire) { w.GraphQL = &p }

// Returns the argument's own name, such as input.body, since templates read a
// shown GraphQL argument by it (ADR 0019).
func (p graphQLPattern) shownName(f approval.FieldPath) texttmpl.Name { return texttmpl.Name(f) }

func (p graphQLPattern) describe() string {
	return "GraphQL " + string(p.opType) + " " + p.field.String()
}

func (p graphQLPattern) covers(f rootField) bool {
	return p.opType == f.opType && p.field.Matches(string(f.field))
}

type graphQLOperation struct {
	servedOperation
	root graphQLPattern
}

// Returns what the GraphQL request runs, one invocation per root field that
// the document selects.
func (p *graphQLProtocol) invocations(r httpRequest) ([]invocation, bool, error) {
	if !r.postsTo(graphQLPath) {
		return nil, false, nil
	}
	fields, err := rootFields(r.json())
	if err != nil {
		return nil, true, fmt.Errorf("reading the GraphQL request: %w", err)
	}
	invs := make([]invocation, len(fields))
	for i, f := range fields {
		o, params, ok := firstOperation(p.ops, r, func(o graphQLOperation) bool { return o.root.covers(f) })
		if !ok {
			return nil, true, r.noOperation(f.pattern())
		}
		invs[i] = invocation{o.servedOperation, params, o.shown(f.args)}
	}
	return invs, true, nil
}

// A root field that a GraphQL operation selects, such as mutation addComment.
type rootField struct {
	opType graphQLOperationType
	// The root field's name, not its alias.
	field graphQLFieldName
	// The field's arguments as a JSON object, variables filled in.
	args json.RawMessage
}

// Returns the pattern that covers this root field and no other.
func (f rootField) pattern() graphQLPattern {
	return graphQLPattern{f.opType, approval.MustGlob(string(f.field))}
}

// The name of a GraphQL field, such as addComment.
type graphQLFieldName string

type graphQLOperationType string

const (
	graphQLQuery        graphQLOperationType = "query"
	graphQLMutation     graphQLOperationType = "mutation"
	graphQLSubscription graphQLOperationType = "subscription"
)

var graphQLOperationTypes = []graphQLOperationType{graphQLQuery, graphQLMutation, graphQLSubscription}

// Errors when the text names no GraphQL operation type.
func (t *graphQLOperationType) UnmarshalText(text []byte) (err error) {
	*t, err = oneOf("GraphQL operation type", text, graphQLOperationTypes)
	return err
}

// The path suffix that GraphQL requests are known by, since a server
// dispatches on the path (ADR 0014).
var graphQLPath = requestPath{"graphql"}

// Returns the root fields of the operation that a GraphQL-over-HTTP body runs.
// Errors when the body is not one operation that a server would run, or
// selects a fragment at its root.
func rootFields(body json.RawMessage) ([]rootField, error) {
	b, err := parseGraphQLBody(body)
	if err != nil {
		return nil, err
	}
	op, err := b.operation()
	if err != nil {
		return nil, err
	}
	var selected []rootField
	for _, sel := range op.SelectionSet {
		// ponytail: a fragment at the root is refused; expand it if a client
		// sends one.
		f, ok := sel.(*ast.Field)
		if !ok {
			return nil, errors.New("a fragment at the root")
		}
		args := map[string]any{}
		for _, a := range f.Arguments {
			if args[a.Name], err = a.Value.Value(b.variables); err != nil {
				return nil, err
			}
		}
		data, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		selected = append(selected, rootField{graphQLOperationType(op.Operation), graphQLFieldName(f.Name), data})
	}
	return selected, nil
}

type graphQLBody struct {
	query         string
	operationName string
	variables     map[string]any
}

// Returns the body as GraphQL over HTTP spells it, without an empty operation
// name.
func (b graphQLBody) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Query         string         `json:"query"`
		OperationName string         `json:"operationName,omitempty"`
		Variables     map[string]any `json:"variables"`
	}{b.query, b.operationName, b.variables})
}

// Errors when the body is no JSON object with a query, or its operation name
// or variables have the wrong JSON type.
func parseGraphQLBody(body json.RawMessage) (graphQLBody, error) {
	// A map, since a struct would take "Query" for "query" and the server would
	// not.
	var fields map[string]json.RawMessage
	b := graphQLBody{variables: map[string]any{}}
	if err := json.Unmarshal(body, &fields); err != nil {
		return graphQLBody{}, errors.New("the body is no JSON object")
	}
	if err := json.Unmarshal(fields["query"], &b.query); err != nil {
		return graphQLBody{}, errors.New("no query")
	}
	if raw, ok := fields["operationName"]; ok && json.Unmarshal(raw, &b.operationName) != nil {
		return graphQLBody{}, errors.New("the operation name is no string")
	}
	if raw, ok := fields["variables"]; ok && string(raw) != "null" {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&b.variables); err != nil {
			return graphQLBody{}, errors.New("the variables are no JSON object")
		}
	}
	return b, nil
}

// Returns the operation that a server runs for the body, and fills the
// variables that the body leaves out with their defaults. Errors when the
// query does not parse or does not name one operation to run.
func (b *graphQLBody) operation() (*ast.OperationDefinition, error) {
	doc, err := parser.ParseQuery(&ast.Source{Input: b.query})
	if err != nil {
		return nil, err
	}
	if b.operationName == "" && len(doc.Operations) != 1 {
		return nil, errors.New("the request names no operation, and the document does not hold exactly one")
	}
	op := doc.Operations.ForName(b.operationName)
	if op == nil {
		return nil, fmt.Errorf("no operation %q", b.operationName)
	}
	for _, def := range op.VariableDefinitions {
		if _, ok := b.variables[def.Variable]; !ok && def.DefaultValue != nil {
			b.variables[def.Variable], _ = def.DefaultValue.Value(nil)
		}
	}
	return op, nil
}
