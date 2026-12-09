package httpproxy

import (
	"strings"
	"text/template"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// A text/template that an operation turns its request into, such as
// "Edit PR {{.repo}}#{{.pull_number}}". It reads the operation's path
// parameters and shown fields, a dotted field as nested names.
type textTemplate struct {
	text string
	tmpl *template.Template
}

// What a text template may call besides the builtins: cut N s keeps s's first
// N characters.
var textFuncs = template.FuncMap{"cut": func(n int, s string) string { return strs.Cut(s, n) }}

func (t textTemplate) IsZero() bool                 { return t.text == "" }
func (t textTemplate) MarshalText() ([]byte, error) { return []byte(t.text), nil }

func (t *textTemplate) UnmarshalText(text []byte) error {
	tmpl, err := template.New("").Option("missingkey=error").Funcs(textFuncs).Parse(string(text))
	if err != nil {
		return err
	}
	*t = textTemplate{string(text), tmpl}
	return nil
}

// Returns the text the template makes of data, or "" for the zero template.
func (t textTemplate) render(data textData) (string, error) {
	if t.IsZero() {
		return "", nil
	}
	var b strings.Builder
	err := t.tmpl.Execute(&b, data)
	return b.String(), err
}

// The values that a text template reads, by name. A dotted name is nested.
type textData map[string]any

func (d textData) set(name string, value string) {
	names := strings.Split(name, ".")
	m := d
	for _, n := range names[:len(names)-1] {
		next, ok := m[n].(textData)
		if !ok {
			next = textData{}
			m[n] = next
		}
		m = next
	}
	m[names[len(names)-1]] = value
}

// Returns the names that the operation's templates may read: its path's
// parameters and its shown fields, each set to value.
func (o Operation) textData(value string) textData {
	d := textData{}
	for _, name := range o.URL.Path.params() {
		d.set(string(name), value)
	}
	for _, path := range o.Show {
		d.set(string(path), value)
	}
	return d
}

// Errors when a template reads a name that the operation does not declare.
func (o Operation) checkText() error {
	_, err := o.text(nil, nil, o.textData("x"))
	return err
}

// Returns what the operation's templates make of the parameters and shown
// fields. The summary is one line.
func (o Operation) render(params approval.Params, shown approval.ShownFields) (approval.OperationText, error) {
	return o.text(params, shown, o.textData(""))
}

func (o Operation) text(params approval.Params, shown approval.ShownFields, d textData) (approval.OperationText, error) {
	for _, p := range params {
		d.set(string(p.Name), strings.Join(p.Values, ", "))
	}
	for _, f := range shown {
		d.set(string(f.Path), f.Text())
	}
	summary, err := o.Summary.render(d)
	if err != nil {
		return approval.OperationText{}, err
	}
	description, err := o.Description.render(d)
	if err != nil {
		return approval.OperationText{}, err
	}
	return approval.OperationText{Summary: strings.Join(strings.Fields(summary), " "), Description: strings.TrimSpace(description)}, nil
}
