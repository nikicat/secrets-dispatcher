package httpproxy

import (
	"encoding/json"
	"errors"
	"fmt"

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
	Host HostPattern
	// The zero path matches every path.
	Path PathTemplate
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

// An operation's request as the config spells it: one protocol key, such as
// git in {git: push}, and the URL pattern's host and path (ADR 0019).
type requestWire struct {
	Method  *approval.HTTPMethod `yaml:"method,omitempty"`
	Git     *gitService          `yaml:"git,omitempty"`
	GraphQL *graphQLPattern      `yaml:"graphql,omitempty"`
	Host    HostPattern          `yaml:"host,omitempty"`
	Path    PathTemplate         `yaml:"path,omitempty"`
}

// Returns the patterns of the protocol keys that the request names.
func (w requestWire) patterns() []requestPattern {
	var ps []requestPattern
	if w.Method != nil {
		ps = append(ps, plainPattern{*w.Method})
	}
	if w.Git != nil {
		ps = append(ps, *w.Git)
	}
	if w.GraphQL != nil {
		ps = append(ps, *w.GraphQL)
	}
	return ps
}

func (o Operation) MarshalYAML() (any, error) {
	w := operationWire{Name: o.Name, Request: requestWire{Host: o.URL.Host, Path: o.URL.Path}, Show: o.Show, TextTemplates: o.TextTemplates}
	o.pattern.setIn(&w.Request)
	return w, nil
}

// Errors when the request names no protocol key or several, when the protocol
// cannot match the URL pattern, as Operation.checkText does, or when a value
// does not decode. An unknown key errors only when the decoder knows fields,
// as the config's does.
func (o *Operation) UnmarshalYAML(unmarshal func(any) error) error {
	var w operationWire
	if err := unmarshal(&w); err != nil {
		return err
	}
	patterns := w.Request.patterns()
	if len(patterns) != 1 {
		return fmt.Errorf("%s: the request must name one protocol key, and names %d", w.Name, len(patterns))
	}
	*o = Operation{w.Name, urlPattern{w.Request.Host, w.Request.Path}, w.Show, w.TextTemplates, patterns[0]}
	if err := o.pattern.checkURL(o.URL); err != nil {
		return fmt.Errorf("%s: %w", o.Name, err)
	}
	if err := o.checkText(); err != nil {
		return fmt.Errorf("%s: %w", o.Name, err)
	}
	return nil
}

// Errors when the name or the protocol is missing, or when the host is not
// one of the API's hosts.
func (o Operation) validate(hosts []approval.HTTPHost) error {
	switch {
	case o.Name == "":
		return fmt.Errorf("no name")
	case o.pattern == nil:
		return fmt.Errorf("%s: no request", o.Name)
	case !o.URL.Host.in(hosts):
		return fmt.Errorf("%s: host %s is not one of the API's hosts", o.Name, o.URL.Host)
	}
	return nil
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
			Description: texttmpl.Labelled(o.Show),
		},
	}
}
