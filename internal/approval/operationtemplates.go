package approval

import (
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// A request's text besides its subject, which comes only from the sender
// (ADR 0021).
type Text struct {
	Action Action `json:"action"`
	// Zero when the request names nothing, such as a search for every item.
	Target      TargetName  `json:"target,omitzero"`
	Description Description `json:"description,omitzero"`
}

// The templates of the dispatcher's own operations, by operation (ADR 0024).
type OperationTemplates map[OperationName]TextTemplates

//go:embed operations.yaml
var defaultTemplatesYAML []byte

// The templates that ship in the binary (ADR 0024).
var defaultTemplates OperationTemplates

//go:embed operations.tmpl
var definitionsText string

// The templates that every built-in operation's template may call.
var definitions = func() texttmpl.Template {
	t, err := texttmpl.Parse(definitionsText)
	if err != nil {
		panic(fmt.Sprintf("operations.tmpl: %v", err))
	}
	return t
}()

func init() {
	if err := yaml.Unmarshal(defaultTemplatesYAML, &defaultTemplates); err != nil {
		panic(fmt.Sprintf("operations.yaml: %v", err))
	}
}

// The values that each built-in operation's templates may read, as
// Template.Check takes them.
var builtinValues = map[OperationName]texttmpl.Values{
	OperationSecretRead:    SecretObjects{{}}.textValues(),
	OperationSecretUnlock:  SecretObjects{{}}.textValues(),
	OperationSecretWrite:   SecretObjects{{}}.textValues(),
	OperationSecretDelete:  SecretObjects{{}}.textValues(),
	OperationSecretSearch:  SearchPayload{}.textValues(),
	OperationSSHSign:       SSHSignPayload{}.textValues(),
	OperationGPGSignCommit: (&GPGSignInfo{signed: SignedCommit{}}).textValues(),
	OperationGPGSignTag:    (&GPGSignInfo{signed: SignedTag{}}).textValues(),
	OperationGPGSignPush:   (&GPGSignInfo{signed: SignedPush{RefUpdates: "old new ref"}}).textValues(),
}

// Decodes with the caller's decoder, so that it still refuses an unknown key.
// Errors when an operation is not one of the dispatcher's own, when a template
// calls lookup, or as Template.Check does.
func (ts *OperationTemplates) UnmarshalYAML(unmarshal func(any) error) error {
	var m map[OperationName]TextTemplates
	if err := unmarshal(&m); err != nil {
		return err
	}
	for op, t := range m {
		m[op] = t.with(definitions)
	}
	var errs []error
	for _, op := range slices.Sorted(maps.Keys(m)) {
		if err := m[op].checkBuiltin(op); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", op, err))
		}
	}
	*ts = m
	return errors.Join(errs...)
}

func (t TextTemplates) checkBuiltin(op OperationName) error {
	values, ok := builtinValues[op]
	if !ok {
		return fmt.Errorf("no such operation; one of %v", slices.Sorted(maps.Keys(builtinValues)))
	}
	var errs []error
	for name, tmpl := range t.Templates() {
		errs = append(errs, tmpl.Check(name, values))
		if tmpl.CallsLookup() {
			errs = append(errs, fmt.Errorf("%s: a built-in operation has no lookups", name))
		}
	}
	return errors.Join(errs...)
}

// Returns the templates that ship in the binary, with each template that ts
// sets in their place.
func (ts OperationTemplates) WithDefaults() OperationTemplates {
	out := maps.Clone(defaultTemplates)
	for op, own := range ts {
		out[op] = own.or(out[op])
	}
	return out
}

// Returns the operation's text made of the values. The shipped templates are
// the fallback (ADR 0024).
func (ts OperationTemplates) render(op OperationName, values texttmpl.Values) Text {
	return ts[op].Render(op, values, texttmpl.NoLookups{}, defaultTemplates[op])
}
