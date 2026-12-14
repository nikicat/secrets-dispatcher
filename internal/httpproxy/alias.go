package httpproxy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// A path prefix that the API reads as another, whose parameters a lookup
// names, such as GitHub's /repositories/{repository_id} read as
// /repos/{owner}/{repo} (ADR 0019).
type Alias struct {
	// The zero pattern matches every host of the API.
	Host HostPattern `yaml:"host,omitempty"`
	// Its parameters are the lookup's params, in order.
	Prefix PathTemplate `yaml:"prefix"`
	// Answers the path that the prefix stands for.
	Lookup LookupName `yaml:"lookup"`
	// Matches every path that the lookup may answer.
	As PathTemplate `yaml:"as"`
}

// Returns the prefix's parameters and the path after it, when the alias
// matches the HTTP request's host and the start of its path, or false.
func (a Alias) at(r httpRequest) (approval.Params, requestPath, bool) {
	if !a.Host.admits(r.url.HTTPHost()) {
		return nil, nil, false
	}
	return a.Prefix.matchPrefix(r.path)
}

// Errors when a field is missing, when the prefix holds a {name*}, when the
// host is not one of the API's, when the API has no such lookup, or when the
// prefix's parameters are not the lookup's params in order.
func (a Alias) validate(hosts []approval.HTTPHost, lookups map[LookupName]LookupConfig) error {
	switch {
	case a.Prefix.IsZero():
		return errors.New("no prefix")
	case a.As.IsZero():
		return errors.New("no as")
	case a.Prefix.holdsRest():
		return fmt.Errorf("prefix %s holds a {name*}, which leaves no path after it", a.Prefix)
	case !a.Host.in(hosts):
		return fmt.Errorf("host %s is not one of the API's hosts", a.Host)
	}
	l, ok := lookups[a.Lookup]
	if !ok {
		return fmt.Errorf("no lookup %q", a.Lookup)
	}
	if params := a.Prefix.params(); !slices.Equal(params, l.Params) {
		return fmt.Errorf("prefix %s has parameters %v, and lookup %q takes %v", a.Prefix, params, a.Lookup, l.Params)
	}
	return nil
}

// Returns the path that the prefix stands for, as its lookup answers for the
// prefix's parameters. Errors when the lookup fails or answers a path that As
// does not match.
func (a Alias) answer(l lookuper, params approval.Params) (requestPath, error) {
	var args lookupArgs
	for _, name := range a.Prefix.params() {
		args = append(args, paramValue(params, name))
	}
	text, err := l.result(a.Lookup, args)
	if err != nil {
		return nil, fmt.Errorf("lookup %q failed: %w", a.Lookup, err)
	}
	parts, err := pathParts(string(text))
	if err != nil {
		return nil, fmt.Errorf("lookup %q: %w", a.Lookup, err)
	}
	if _, ok := a.As.match(parts); !ok {
		return nil, fmt.Errorf("lookup %q answered %q, which %s does not match", a.Lookup, text, a.As)
	}
	return parts, nil
}

// Returns As with x for each parameter, the path that the checks at load read
// the prefix as.
func (a Alias) sample(approval.Params) (requestPath, error) {
	var params approval.Params
	for _, name := range a.As.params() {
		params = append(params, approval.Param{Name: name, Values: []string{"x"}})
	}
	return a.As.fill(params)
}

// Returns the path that an alias's prefix stands for, given the prefix's
// parameters.
type aliasHead func(a Alias, params approval.Params) (requestPath, error)

// Returns the aliasHead that asks the alias's lookup through l.
func answeredBy(l lookuper) aliasHead {
	return func(a Alias, params approval.Params) (requestPath, error) { return a.answer(l, params) }
}

// An API's aliases. The first whose prefix matches a request reads it.
type aliases []Alias

// Errors as Alias.validate does, naming the alias.
func (as aliases) validate(hosts []approval.HTTPHost, lookups map[LookupName]LookupConfig) error {
	for i, a := range as {
		if err := a.validate(hosts, lookups); err != nil {
			return fmt.Errorf("aliases[%d]: %w", i, err)
		}
	}
	return nil
}

// Returns the HTTP request with the prefix of the first alias that matches it
// replaced by the path that head names, or the request as it is when none
// matches. Only matching reads the new path: the request goes upstream as it
// came. Errors with aliasError when head fails.
func (as aliases) read(r httpRequest, head aliasHead) (httpRequest, error) {
	for _, a := range as {
		params, rest, ok := a.at(r)
		if !ok {
			continue
		}
		path, err := head(a, params)
		if err != nil {
			return r, aliasError{a, err}
		}
		r.path = append(slices.Clone(path), rest...)
		return r, nil
	}
	return r, nil
}

// The refusal of a request whose alias cannot say what its prefix stands for
// (ADR 0019).
type aliasError struct {
	alias Alias
	err   error
}

func (e aliasError) Error() string {
	return fmt.Sprintf("cannot read %s as %s: %v", e.alias.Prefix, e.alias.As, e.err)
}

func (e aliasError) Unwrap() error { return e.err }

// An API's lookups, as its templates and its aliases call them.
type lookuper interface {
	texttmpl.Lookuper
	// Returns the text that the named lookup makes for the arguments. Errors
	// when the lookup fails.
	result(name LookupName, args lookupArgs) (lookupResult, error)
}
