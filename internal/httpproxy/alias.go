package httpproxy

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// A path prefix that the API reads as the path that its lookup answers for the
// prefix's parameters, such as GitHub's /repositories/{repository_id} read as
// /repos/{owner}/{repo} (ADR 0019).
type Alias struct {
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
func (a Alias) at(r httpRequest) (pathMatch, bool) {
	if !a.Host.admits(r.url.HTTPHost()) {
		return pathMatch{}, false
	}
	return a.Prefix.matchPrefix(r.path)
}

// Errors when Prefix or As is missing, when Prefix holds a {name*}, or when the
// host is not one of the API's.
func (a Alias) validate(hosts []approval.HTTPHost) error {
	switch _, holdsRest := a.Prefix.rest(); {
	case a.Prefix.IsZero():
		return errors.New("no prefix")
	case a.As.IsZero():
		return errors.New("no as")
	case holdsRest:
		return fmt.Errorf("prefix %s holds a {name*}, which leaves no path after it", a.Prefix)
	}
	return a.Host.checkIn(hosts)
}

// Errors as lookupSet.get does, or when the prefix's parameters are not the
// lookup's params in order.
func (a Alias) checkLookup(lookups lookupSet) error {
	l, err := lookups.get(a.Lookup)
	if err != nil {
		return err
	}
	if params := a.Prefix.params(); !slices.Equal(params, l.Params) {
		return fmt.Errorf("prefix %s has parameters %v, and lookup %q takes %v", a.Prefix, params, a.Lookup, l.Params)
	}
	return nil
}

// Returns the path that the prefix stands for, as its lookup answers for the
// prefix's parameters. Errors when the lookup fails, answers text that is not a
// path, or answers a path that As does not match.
func (a Alias) answer(l lookuper, params approval.Params) (requestPath, error) {
	text, err := l.result(a.Lookup, argsOf(params, a.Prefix.params()))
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

// Returns As filled with sampleArg for each parameter.
func (a Alias) sample(approval.Params) (requestPath, error) {
	var params approval.Params
	for _, name := range a.As.params() {
		params = append(params, approval.Param{Name: name, Values: []string{sampleArg}})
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

type Aliases []Alias

// Errors as Alias.validate does, naming the alias.
func (as Aliases) validate(hosts []approval.HTTPHost) error {
	return as.check(func(a Alias) error { return a.validate(hosts) })
}

// Errors as Alias.checkLookup does, naming the alias.
func (as Aliases) checkLookups(lookups lookupSet) error {
	return as.check(func(a Alias) error { return a.checkLookup(lookups) })
}

// Errors with f's error for the first alias that fails it, naming the alias.
func (as Aliases) check(f func(Alias) error) error {
	for i, a := range as {
		if err := f(a); err != nil {
			return fmt.Errorf("aliases[%d]: %w", i, err)
		}
	}
	return nil
}

// Returns the HTTP request with the path that head names in place of the prefix
// of the first alias that matches, or unchanged when none matches. Errors with
// aliasError when head fails.
func (as Aliases) read(r httpRequest, head aliasHead) (httpRequest, error) {
	for _, a := range as {
		m, ok := a.at(r)
		if !ok {
			continue
		}
		path, err := head(a, m.params)
		if err != nil {
			return r, aliasError{a, err}
		}
		r.path = append(slices.Clone(path), m.rest...)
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

// Returns 502, and records nothing (ADR 0019).
func (aliasError) refuse(clientHandler, httpRequest, *API) (int, []approval.RequestID) {
	return http.StatusBadGateway, nil
}
