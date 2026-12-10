package httpproxy

import (
	"fmt"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

var _ protocol = (*plainProtocol)(nil)
var _ urlMatcher = plainOperation{}

// The HTTP requests that no other protocol claims. Its operations name a
// method and a path.
type plainProtocol struct {
	ops []plainOperation
}

type plainOperation struct {
	servedOperation
	method approval.HTTPMethod
}

// Errors when the method is missing or does not decode, or when the operation
// has no path. A null method decodes without calling UnmarshalText.
func (p *plainProtocol) add(o servedOperation) error {
	var method approval.HTTPMethod
	if err := o.pattern.Decode(&method); err != nil {
		return err
	}
	switch {
	case method == "":
		return fmt.Errorf("no method")
	case o.URL.Path.IsZero():
		return fmt.Errorf("no path")
	}
	p.ops = append(p.ops, plainOperation{o, method})
	return nil
}

// Returns what the HTTP request runs, among the operations of its method.
// Claims every HTTP request, since plain is the fallback.
func (p *plainProtocol) invocations(r httpRequest) ([]invocation, bool, error) {
	o, params, ok := firstOperation(p.ops, r, func(o plainOperation) bool { return o.method == r.method })
	if !ok {
		return nil, true, r.noOperation(string(r.method), plainKey, r.method)
	}
	return []invocation{{o.servedOperation, params, o.shown(r.json())}}, true, nil
}
