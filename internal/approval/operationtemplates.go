package approval

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// A request's text besides its subject, which comes only from the sender
// (ADR 0021).
type Text struct {
	Action Action
	// Zero when the request names nothing, such as a search for every item.
	Target      TargetName
	Description Description
}

// The templates of the dispatcher's own operations, by operation (ADR 0024).
type OperationTemplates map[OperationName]TextTemplates

//go:embed operations.yaml
var defaultTemplatesYAML []byte

// The templates that ship in the binary. Every built-in operation has one.
// They decode unchecked, since the check reads builtinValues, which a package
// variable cannot wait for; TestDefaultTemplates checks them.
var defaultTemplates = func() OperationTemplates {
	var ts map[OperationName]TextTemplates
	if err := yaml.Unmarshal(defaultTemplatesYAML, &ts); err != nil {
		panic(fmt.Sprintf("operations.yaml: %v", err))
	}
	return ts
}()

// The values that each built-in operation's templates read, each empty but a
// list, which holds one record so that the check knows its fields.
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
// Errors when an operation is not one of the dispatcher's own, or when a
// template reads a value that its operation does not have or calls lookup.
func (ts *OperationTemplates) UnmarshalYAML(unmarshal func(any) error) error {
	var m map[OperationName]TextTemplates
	if err := unmarshal(&m); err != nil {
		return err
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
		d := out[op]
		for _, f := range []struct{ own, def *texttmpl.Template }{
			{&own.Action, &d.Action}, {&own.Target, &d.Target}, {&own.Description, &d.Description},
		} {
			if !f.own.IsZero() {
				*f.def = *f.own
			}
		}
		out[op] = d
	}
	return out
}

// Returns the operation's text made of the values. A template of ts that fails
// or makes only whitespace gives way to the default's, and an action to the
// operation's name (ADR 0024). A failure is logged.
func (ts OperationTemplates) render(op OperationName, values texttmpl.Values) Text {
	own, def := ts[op], defaultTemplates[op]
	return Text{
		Action:      NewAction(cmp.Or(firstText(op, values, own.Action, def.Action), string(op))),
		Target:      NewTargetName(firstText(op, values, own.Target, def.Target)),
		Description: DescriptionOf(firstText(op, values, own.Description, def.Description)),
	}
}

// Returns the first text that a template makes of the values, besides
// whitespace, or "".
func firstText(op OperationName, values texttmpl.Values, ts ...texttmpl.Template) string {
	for _, t := range ts {
		text, err := t.Render(values, texttmpl.NoLookups{})
		if err != nil {
			slog.Warn("an operation's template failed; the approval shows the default text", "operation", op, "error", err)
			continue
		}
		if strings.TrimSpace(text) != "" {
			return text
		}
	}
	return ""
}
