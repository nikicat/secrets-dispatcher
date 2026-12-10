package httpproxy

import (
	"cmp"
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"

	"github.com/jba/templatecheck"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// A Go text/template that makes an approval's action, target or description from a
// request, such as "{{.owner}}/{{.repo}}#{{.pull_number}}" (ADR 0021).
type textTemplate struct {
	text string
	tmpl *template.Template
}

// Functions a text template may call besides the builtins. cut N s returns strs.Truncate(s, N).
var textFuncs = template.FuncMap{"cut": func(n int, s string) string { return strs.Truncate(s, n) }}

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
// parameters and its shown fields, each empty.
func (o Operation) textData() textData {
	d := textData{}
	for _, name := range o.URL.Path.params() {
		d.set(string(name), "")
	}
	for _, path := range o.Show {
		d.set(string(path), "")
	}
	return d
}

// Errors when a template reads a name that the operation does not declare.
func (o Operation) checkText() error {
	d := o.textData()
	return errors.Join(o.Action.check("action", d), o.Target.check("target", d), o.Description.check("description", d))
}

// What an operation's templates make of a request, each empty when the
// operation has no template for it or the template failed.
type renderedText struct{ action, target, description string }

// Returns what the operation's templates make of the invocation's parameters
// and shown fields.
func (inv invocation) text() (renderedText, error) {
	d := inv.op.textData()
	for _, p := range inv.params {
		d.set(string(p.Name), p.Text())
	}
	for _, f := range inv.shown {
		d.set(string(f.Path), f.Text())
	}
	return inv.op.text(d)
}

// Returns what the operation's templates make of d. A template that fails
// leaves its part empty, and its error is returned with the others.
func (o Operation) text(d textData) (renderedText, error) {
	var errs []error
	render := func(t textTemplate) string {
		text, err := t.render(d)
		if err != nil {
			errs = append(errs, err)
			return ""
		}
		return text
	}
	text := renderedText{render(o.Action), render(o.Target), render(o.Description)}
	return text, errors.Join(errs...)
}

// Errors when the template, run with data, would read a name that data does not
// have, in any branch, or would call a function or template wrongly. The error
// calls the template name.
func (t textTemplate) check(name string, data textData) error {
	if t.IsZero() {
		return nil
	}
	// templatecheck checks against a Go type, whose fields are exported, so it
	// runs on a copy whose names all start with X.
	c := template.New(name).Funcs(textFuncs)
	for _, tt := range t.tmpl.Templates() {
		tree := tt.Tree.Copy()
		exportNames(tree.Root)
		if _, err := c.AddParseTree(cmp.Or(tt.Name(), name), tree); err != nil {
			return err
		}
	}
	if err := templatecheck.CheckText(c, reflect.New(data.structOf()).Elem().Interface()); err != nil {
		return errors.New(exportedName.ReplaceAllString(err.Error(), "$1"))
	}
	return nil
}

// A name in a templatecheck error, as exportNames spelled it.
var exportedName = regexp.MustCompile(`\bX(\w)`)

// Returns a struct type with a field X<name> for each name, a nested name's
// field a struct of its own and any other's a string.
func (d textData) structOf() reflect.Type {
	var fields []reflect.StructField
	for _, n := range slices.Sorted(maps.Keys(d)) {
		typ := reflect.TypeFor[string]()
		if nested, ok := d[n].(textData); ok {
			typ = nested.structOf()
		}
		fields = append(fields, reflect.StructField{Name: "X" + n, Type: typ})
	}
	return reflect.StructOf(fields)
}

// Prefixes every field name the tree reads with X.
func exportNames(n parse.Node) {
	export := func(names []string) {
		for i := range names {
			names[i] = "X" + names[i]
		}
	}
	switch n := n.(type) {
	case *parse.ListNode:
		if n != nil {
			for _, c := range n.Nodes {
				exportNames(c)
			}
		}
	case *parse.ActionNode:
		exportNames(n.Pipe)
	case *parse.TemplateNode:
		exportNames(n.Pipe)
	case *parse.IfNode:
		exportNames(&n.BranchNode)
	case *parse.WithNode:
		exportNames(&n.BranchNode)
	case *parse.RangeNode:
		exportNames(&n.BranchNode)
	case *parse.BranchNode:
		exportNames(n.Pipe)
		exportNames(n.List)
		exportNames(n.ElseList)
	case *parse.PipeNode:
		if n != nil {
			for _, c := range n.Cmds {
				exportNames(c)
			}
		}
	case *parse.CommandNode:
		for _, a := range n.Args {
			exportNames(a)
		}
	case *parse.FieldNode:
		export(n.Ident)
	case *parse.VariableNode:
		export(n.Ident[1:])
	case *parse.ChainNode:
		exportNames(n.Node)
		export(n.Field)
	}
}
