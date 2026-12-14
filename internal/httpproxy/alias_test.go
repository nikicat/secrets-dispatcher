package httpproxy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// An alias fails to load for each error that Alias.validate names.
func TestAliasConfigIsChecked(t *testing.T) {
	for want, edit := range map[string]func(*Alias){
		"aliases[0]: no prefix":                          func(a *Alias) { a.Prefix = PathTemplate{} },
		"aliases[0]: no as":                              func(a *Alias) { a.As = PathTemplate{} },
		"holds a {name*}, which leaves no path after it": func(a *Alias) { a.Prefix = pathTemplate("/repositories/{repository_id*}") },
		"host example.com is not one of the API's hosts": func(a *Alias) { a.Host = HostPattern{approval.NewHTTPHost("example.com")} },
		`no lookup "nope"`:                               func(a *Alias) { a.Lookup = "nope" },
		`prefix /repositories/{id} has parameters [id], and lookup "repositoryPath" takes [repository_id]`: func(a *Alias) {
			a.Prefix = pathTemplate("/repositories/{id}")
		},
	} {
		cfg, _ := loadPreset(t, "github")
		require.NoError(t, cfg.Validate())
		edit(&cfg.Aliases[0])
		assert.ErrorContains(t, cfg.Validate(), want)
	}
}

// A lookup's own request is checked through the aliases, so one under an
// alias's prefix runs the operation that the alias reads it as.
func TestLookupIsCheckedThroughAliases(t *testing.T) {
	cfg, _ := loadPreset(t, "github")
	cfg.Aliases = nil
	assert.ErrorContains(t, cfg.Validate(), "github: lookups.repositoryPath: no operation matches GET /repositories/x")
}

// A lookup that answers a path which the alias's as does not match, or that
// fails, refuses the request.
func TestAliasRefusesABadAnswer(t *testing.T) {
	cfg, _ := loadPreset(t, "github")
	a := cfg.Aliases[0]
	params := approval.Params{{Name: "repository_id", Values: []string{"123"}}}
	for answer, want := range map[fakeLookup]string{
		{text: "/repos/alice/app"}:     "",
		{text: "/repos/alice/app/x"}:   `answered "/repos/alice/app/x", which /repos/{owner}/{repo} does not match`,
		{text: "alice/app"}:            `does not start with /`,
		{err: errors.New("timed out")}: `lookup "repositoryPath" failed: timed out`,
	} {
		path, err := a.answer(answer, params)
		if want == "" {
			require.NoError(t, err)
			assert.Equal(t, requestPath{"repos", "alice", "app"}, path)
			continue
		}
		assert.ErrorContains(t, err, want, answer.text)
	}
}

// A lookuper that answers every lookup alike.
type fakeLookup struct {
	text lookupResult
	err  error
}

var _ lookuper = fakeLookup{}

func (f fakeLookup) Lookup(LookupName, ...string) (string, error) { return string(f.text), f.err }

func (f fakeLookup) result(LookupName, lookupArgs) (lookupResult, error) { return f.text, f.err }
