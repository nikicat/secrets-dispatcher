package httpproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// The name that an API gives one of its operations, such as issues.comment.
type OperationName string

// Errors when the text is not a valid approval.OperationName.
func (n *OperationName) UnmarshalText(text []byte) error {
	var full approval.OperationName
	if err := full.UnmarshalText(text); err != nil {
		return err
	}
	*n = OperationName(full)
	return nil
}

// Returns the name that rules match, such as github.issues.comment (ADR 0020).
func (n OperationName) in(api approval.HTTPAPIName) approval.OperationName {
	return approval.OperationName(string(api) + "." + string(n))
}

// A call that an API serves, such as issues.comment. A proxied request reaches
// the approver only as one of its API's operations (ADR 0019).
type Operation struct {
	Name OperationName
	URL  urlPattern
	// The body fields that the operation's approval shows.
	Show []approval.FieldPath
	approval.TextTemplates
	pattern requestPattern
}

// An operation as an API serves it.
type servedOperation struct {
	Operation
	// Such as github.issues.comment (ADR 0020).
	fullName approval.OperationName
	// The templates that stand in for its own (ADR 0021).
	defaults approval.TextTemplates
}

type urlPattern struct {
	Host HostPattern `yaml:"host,omitempty"`
	// The zero path matches every path.
	Path PathTemplate `yaml:"path,omitempty"`
}

// Returns the path's parameters when the pattern matches the HTTP request's
// host and path, or false.
func (u urlPattern) at(r httpRequest) (approval.Params, bool) {
	if !u.Host.admits(r.url.HTTPHost()) {
		return nil, false
	}
	if u.Path.IsZero() {
		return nil, true
	}
	return u.Path.match(r.path)
}

// An operation as the config spells it.
type operationWire struct {
	Name                   OperationName        `yaml:"name"`
	Request                requestWire          `yaml:"request"`
	Show                   []approval.FieldPath `yaml:"show,omitempty"`
	approval.TextTemplates `yaml:",inline"`
}

// An operation's request as the config spells it (ADR 0019).
type requestWire struct {
	urlPattern `yaml:",inline"`
	Method     *plainPattern   `yaml:"method,omitempty"`
	Git        *gitService     `yaml:"git,omitempty"`
	GraphQL    *graphQLPattern `yaml:"graphql,omitempty"`
}

// Returns the keys that name a protocol, with their patterns (ADR 0019).
func (w requestWire) protocolKeys() []variantKey[requestPattern] {
	return []variantKey[requestPattern]{
		keyOf("git", w.Git),
		keyOf("graphql", w.GraphQL),
		keyOf("method", w.Method),
	}
}

func (o Operation) MarshalYAML() (any, error) {
	w := operationWire{Name: o.Name, Request: requestWire{urlPattern: o.URL}, Show: o.Show, TextTemplates: o.TextTemplates}
	o.pattern.setIn(&w.Request)
	return w, nil
}

// Errors when the request names no protocol key or several, when a value does
// not decode, or as requestPattern.checkURL, Operation.checkShownNames and
// Operation.checkText do.
func (o *Operation) UnmarshalYAML(unmarshal func(any) error) error {
	var w operationWire
	if err := unmarshal(&w); err != nil {
		return err
	}
	op, err := w.operation()
	if err != nil {
		return fmt.Errorf("%s: %w", w.Name, err)
	}
	*o = op
	return nil
}

// Returns the operation that the config spells. Errors as
// Operation.UnmarshalYAML does once every value has decoded.
func (w operationWire) operation() (Operation, error) {
	pattern, err := oneVariant(w.Request.protocolKeys()...)
	if err != nil {
		return Operation{}, err
	}
	o := Operation{Name: w.Name, URL: w.Request.urlPattern, Show: w.Show, TextTemplates: w.TextTemplates, pattern: pattern}
	if err := o.pattern.checkURL(o.URL); err != nil {
		return Operation{}, err
	}
	if err := o.checkShownNames(); err != nil {
		return Operation{}, err
	}
	if err := o.checkText(); err != nil {
		return Operation{}, err
	}
	return o, nil
}

// Errors when the name is missing, or when the host is not one of the API's
// hosts.
func (o Operation) validate(hosts []approval.HTTPHost) error {
	switch {
	case o.Name == "":
		return fmt.Errorf("no name")
	case !o.URL.Host.in(hosts):
		return fmt.Errorf("%s: host %s is not one of the API's hosts", o.Name, o.URL.Host)
	}
	return nil
}

// Errors when the first segment of a shown field's template name is a path
// parameter's name (ADR 0019).
func (o Operation) checkShownNames() error {
	params := o.URL.Path.params()
	var errs []error
	for _, n := range o.shownNames() {
		if root := approval.ParamName(n.Name.Root()); slices.Contains(params, root) {
			errs = append(errs, fmt.Errorf("shown field %s: templates read it under path parameter %s", n.Label, root))
		}
	}
	return errors.Join(errs...)
}

func (o Operation) at(r httpRequest) (approval.Params, bool) { return o.URL.at(r) }

// Returns the fields of the JSON body that the operation shows, leaving out
// those the body does not have.
func (o Operation) shown(body json.RawMessage) approval.ShownFields {
	var shown approval.ShownFields
	for _, path := range o.Show {
		if value, ok := path.In(body); ok {
			shown = append(shown, approval.ShownField{Path: path, Value: value})
		}
	}
	return shown
}

// Errors as texttmpl.Template.LookupCalls and lookupSet.checkCall do.
func (o Operation) checkLookups(lookups lookupSet) error {
	var errs []error
	for _, t := range o.Templates() {
		calls, err := t.LookupCalls()
		errs = append(errs, err)
		for _, c := range calls {
			errs = append(errs, lookups.checkCall(c))
		}
	}
	return errors.Join(errs...)
}

// Returns the operation as the named API serves it (ADR 0021).
func (o Operation) withDefaults(api approval.HTTPAPIName) servedOperation {
	return servedOperation{
		Operation: o,
		fullName:  o.Name.in(api),
		defaults: approval.TextTemplates{
			Target:      texttmpl.Joined(o.URL.Path.params(), "/"),
			Description: texttmpl.Labelled(o.shownNames()),
		},
	}
}
