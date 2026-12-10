package httpproxy

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// An action of an API, such as issues.comment. A proxied request reaches the
// approver only as one of its API's operations (ADR 0019).
type Operation struct {
	Name approval.OperationName
	URL  urlPattern
	// The body fields that the operation's approval shows.
	Show []approval.FieldPath
	// The templates that render to the approval's action, target and description
	// (ADR 0021).
	Action, Target, Description textTemplate
	// The key of the request that names the operation's protocol, such as git,
	// and its value, such as push, which the protocol reads.
	protocol protocolKey
	pattern  yaml.Node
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

// The keys of an operation's request that every protocol has.
const (
	hostKey = "host"
	pathKey = "path"
)

// An operation as the config spells it. Its request has a host, a path, and
// one protocol key. R is yaml.Node when read and any when written.
type operationWire[R any] struct {
	Name        approval.OperationName `yaml:"name"`
	Request     map[string]R           `yaml:"request"`
	Show        []approval.FieldPath   `yaml:"show,omitempty"`
	Action      textTemplate           `yaml:"action,omitempty"`
	Target      textTemplate           `yaml:"target,omitempty"`
	Description textTemplate           `yaml:"description,omitempty"`
}

func (o Operation) MarshalYAML() (any, error) {
	request := map[string]any{string(o.protocol): &o.pattern}
	if !o.URL.Host.IsZero() {
		request[hostKey] = o.URL.Host
	}
	if !o.URL.Path.IsZero() {
		request[pathKey] = o.URL.Path
	}
	return operationWire[any]{o.Name, request, o.Show, o.Action, o.Target, o.Description}, nil
}

// Errors when the request names no protocol key or several, when the protocol
// does not read its value, when a template does not parse, as checkText does,
// or when the operation has a key that operationWire does not.
func (o *Operation) UnmarshalYAML(node *yaml.Node) error {
	if err := knownKeys[operationWire[yaml.Node]](node); err != nil {
		return err
	}
	var w operationWire[yaml.Node]
	if err := node.Decode(&w); err != nil {
		return err
	}
	*o = Operation{Name: w.Name, Show: w.Show, Action: w.Action, Target: w.Target, Description: w.Description}
	if n, ok := w.Request[hostKey]; ok {
		if err := n.Decode(&o.URL.Host); err != nil {
			return err
		}
	}
	if n, ok := w.Request[pathKey]; ok {
		if err := n.Decode(&o.URL.Path); err != nil {
			return err
		}
	}
	delete(w.Request, hostKey)
	delete(w.Request, pathKey)
	if len(w.Request) != 1 {
		return fmt.Errorf("%s: the request must name one of %v, and names %v", o.Name, protocolKeys(), slices.Sorted(maps.Keys(w.Request)))
	}
	for key, value := range w.Request {
		o.protocol, o.pattern = protocolKey(key), value
	}
	if _, err := protocolsOf([]Operation{*o}); err != nil {
		return err
	}
	if err := o.checkText(); err != nil {
		return fmt.Errorf("%s: %w", o.Name, err)
	}
	return nil
}

// Errors when the mapping has a key that no yaml tag of W names, since
// node.Decode ignores the config's KnownFields.
func knownKeys[W any](node *yaml.Node) error {
	var keys []string
	for f := range reflect.TypeFor[W]().Fields() {
		key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		keys = append(keys, key)
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if k := node.Content[i]; !slices.Contains(keys, k.Value) {
			return fmt.Errorf("line %d: unknown key %q, expected one of %v", k.Line, k.Value, keys)
		}
	}
	return nil
}

// Errors when the name or the protocol is missing, or when the host is not
// one of the API's hosts.
func (o Operation) validate(hosts []approval.HTTPHost) error {
	switch {
	case o.Name == "":
		return fmt.Errorf("no name")
	case o.protocol == "":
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
