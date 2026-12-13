package httpproxy

import (
	"errors"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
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

// What a plain operation matches in an HTTP request: its method.
type plainPattern struct{ method approval.HTTPMethod }

// Errors when the URL pattern has no path.
func (p plainPattern) checkURL(u urlPattern) error {
	if u.Path.IsZero() {
		return errors.New("no path")
	}
	return nil
}

func (p plainPattern) addTo(s protocolSet, o servedOperation) {
	s.plain.ops = append(s.plain.ops, plainOperation{o, p.method})
}

func (p plainPattern) setIn(w *requestWire) { w.Method = &p.method }

func (p plainPattern) describe() string { return string(p.method) }

// Returns what the HTTP request runs, among the operations of its method.
// Claims every HTTP request.
func (p *plainProtocol) invocations(r httpRequest) ([]invocation, bool, error) {
	o, params, ok := firstOperation(p.ops, r, func(o plainOperation) bool { return o.method == r.method })
	if !ok {
		return nil, true, r.noOperation(plainPattern{r.method})
	}
	return []invocation{{o.servedOperation, params, o.shown(r.json())}}, true, nil
}
