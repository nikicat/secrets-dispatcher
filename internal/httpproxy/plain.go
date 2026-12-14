package httpproxy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

var _ protocol = (*plainProtocol)(nil)
var _ urlMatcher = plainOperation{}
var _ requestPattern = plainPattern{}

// The HTTP requests that no other protocol claims. Its operations name a
// method and a path.
type plainProtocol struct {
	ops []plainOperation
}

type plainOperation struct {
	servedOperation
	method approval.HTTPMethod
}

type plainPattern struct{ method approval.HTTPMethod }

// Errors when the URL pattern has no path, or a parameter that bodyName names.
func (p plainPattern) checkURL(u urlPattern) error {
	if u.Path.IsZero() {
		return errors.New("no path")
	}
	if slices.Contains(u.Path.params(), approval.ParamName(bodyName)) {
		return fmt.Errorf("path parameter %s: templates read the body under that name", bodyName)
	}
	return nil
}

func (p plainPattern) addTo(s protocolSet, o servedOperation) {
	s.plain.ops = append(s.plain.ops, plainOperation{o, p.method})
}

// Errors as approval.HTTPMethod.UnmarshalText does.
func (p *plainPattern) UnmarshalText(text []byte) error { return p.method.UnmarshalText(text) }

func (p plainPattern) MarshalText() ([]byte, error) { return []byte(p.method), nil }

func (p plainPattern) setIn(w *requestWire) { w.Method = &p }

func (p plainPattern) describe() string { return string(p.method) }

// The name under which templates read a plain request's body, so that no body
// field can replace a path parameter (ADR 0019).
const bodyName texttmpl.Name = "body"

func (p plainPattern) shownName(f approval.FieldPath) texttmpl.Name {
	return bodyName.Nested(texttmpl.Name(f))
}

// Returns what the HTTP request runs, among the operations of its method.
// Claims every HTTP request.
func (p *plainProtocol) invocations(r httpRequest) ([]invocation, bool, error) {
	o, params, ok := firstOperation(p.ops, r, func(o plainOperation) bool { return o.method == r.method })
	if !ok {
		return nil, true, r.noOperation(plainPattern{r.method})
	}
	return []invocation{{o.servedOperation, params, o.shown(r.json())}}, true, nil
}
