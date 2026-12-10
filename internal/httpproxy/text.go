package httpproxy

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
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

// The functions a template may call besides the builtins (docs/REMOTE-PROXY.md).
var textFuncs = template.FuncMap{
	"cut":           func(n int, s string) string { return strs.Truncate(s, n) },
	oneLineFuncName: strs.OneLine,
	lookupFuncName:  noLookups{}.lookup,
}

const (
	oneLineFuncName = "oneLine"
	lookupFuncName  = "lookup"
)

// What a template's lookup calls go to (ADR 0021).
type lookuper interface {
	// Returns what the named lookup answers for the arguments.
	lookup(name LookupName, args ...string) (string, error)
}

// The lookuper of a template that may not call lookup, such as a lookup's own
// format.
type noLookups struct{}

func (noLookups) lookup(name LookupName, _ ...string) (string, error) {
	return "", fmt.Errorf("lookup %q cannot be called here", name)
}

func (t textTemplate) IsZero() bool                 { return t.text == "" }
func (t textTemplate) MarshalText() ([]byte, error) { return []byte(t.text), nil }

func (t *textTemplate) UnmarshalText(text []byte) error {
	var err error
	*t, err = parseTextTemplate(string(text))
	return err
}

// Errors when the text does not parse as a template.
func parseTextTemplate(text string) (textTemplate, error) {
	tmpl, err := template.New("").Option("missingkey=error").Funcs(textFuncs).Parse(text)
	if err != nil {
		return textTemplate{}, err
	}
	return textTemplate{text, tmpl}, nil
}

// Returns the text the template makes of data, or "" for the zero template.
// Its lookup calls go to l.
func (t textTemplate) render(data templateValues, l lookuper) (string, error) {
	if t.IsZero() {
		return "", nil
	}
	tmpl, err := t.tmpl.Clone()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = tmpl.Funcs(template.FuncMap{lookupFuncName: l.lookup}).Execute(&b, data)
	return b.String(), err
}

type lookupCall struct {
	name LookupName
	args int
}

// Errors when lookups has no lookup of the call's name, or when the call
// passes another number of arguments than its params.
func (c lookupCall) check(lookups map[LookupName]lookup) error {
	l, ok := lookups[c.name]
	switch {
	case !ok:
		return fmt.Errorf("no lookup %q", c.name)
	case c.args != len(l.Params):
		return fmt.Errorf("lookup %q takes %d arguments, and gets %d", c.name, len(l.Params), c.args)
	}
	return nil
}

// Returns the template's lookup calls. A call piped into lookup passes one
// argument more. Errors when a call's first argument is not a quoted name.
func (t textTemplate) lookupCalls() ([]lookupCall, error) {
	if t.IsZero() {
		return nil, nil
	}
	var calls []lookupCall
	var err error
	for _, tt := range t.tmpl.Templates() {
		for n := range nodes(tt.Root) {
			pipe, ok := n.(*parse.PipeNode)
			if !ok {
				continue
			}
			for i, cmd := range pipe.Cmds {
				if id, ok := cmd.Args[0].(*parse.IdentifierNode); !ok || id.Ident != lookupFuncName {
					continue
				}
				name, ok := argAt(cmd, 1).(*parse.StringNode)
				if !ok {
					err = errors.Join(err, fmt.Errorf("%s needs a quoted lookup name first", lookupFuncName))
					continue
				}
				piped := min(i, 1)
				calls = append(calls, lookupCall{LookupName(name.Text), len(cmd.Args) - 2 + piped})
			}
		}
	}
	return calls, err
}

// Returns the command's argument at i, or nil.
func argAt(cmd *parse.CommandNode, i int) parse.Node {
	if i < len(cmd.Args) {
		return cmd.Args[i]
	}
	return nil
}

// The values that a text template reads, by name.
type templateValues map[string]any

func (d templateValues) set(name valueName, value string) {
	names := name.parts()
	m := d
	for _, n := range names[:len(names)-1] {
		next, ok := m[n].(templateValues)
		if !ok {
			next = templateValues{}
			m[n] = next
		}
		m = next
	}
	m[names[len(names)-1]] = value
}

// A name that a text template reads. A dotted name is nested.
type valueName string

// Returns the names that the name nests in templateValues.
func (n valueName) parts() []string { return strings.Split(string(n), ".") }

// Returns the name's parts as quoted index keys, such as "input" "body", which
// read what templateValues.set wrote.
func (n valueName) indexKeys() string {
	keys := n.parts()
	for i, k := range keys {
		keys[i] = strconv.Quote(k)
	}
	return strings.Join(keys, " ")
}

// Returns the names that the operation's templates may read: its path's
// parameters and its shown fields, each empty.
func (o Operation) templateValues() templateValues {
	d := templateValues{}
	for _, name := range o.URL.Path.params() {
		d.set(valueName(name), "")
	}
	for _, path := range o.Show {
		d.set(valueName(path), "")
	}
	return d
}

// Errors when a template reads a name that the operation does not declare.
func (o Operation) checkText() error {
	d := o.templateValues()
	var errs []error
	for name, t := range o.templates() {
		errs = append(errs, t.check(name, d))
	}
	return errors.Join(errs...)
}

// Returns the invocation's parameters and shown fields by the names that the
// operation's templates read.
func (inv invocation) templateValues() templateValues {
	d := inv.op.templateValues()
	for _, p := range inv.params {
		d.set(valueName(p.Name), p.Text())
	}
	for _, f := range inv.shown {
		d.set(valueName(f.Path), f.Text())
	}
	return d
}

// Errors when the template, run with data, would read a name that data does not
// have, in any branch, or would call a function or template wrongly. The error
// calls the template name.
func (t textTemplate) check(name string, data templateValues) error {
	if t.IsZero() {
		return nil
	}
	// templatecheck checks against a Go type, whose fields are exported, so it
	// runs on a copy whose names all start with exportPrefix.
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

// Starts every name in the copy that templatecheck checks, making it exported.
const exportPrefix = "X"

// A name in a templatecheck error, as exportNames spelled it.
var exportedName = regexp.MustCompile(`\b` + regexp.QuoteMeta(exportPrefix) + `(\w)`)

// Returns a struct type with a field exportPrefix+name for each name, a nested
// name's field a struct of its own and any other's a string.
func (d templateValues) structOf() reflect.Type {
	var fields []reflect.StructField
	for _, n := range slices.Sorted(maps.Keys(d)) {
		typ := reflect.TypeFor[string]()
		if nested, ok := d[n].(templateValues); ok {
			typ = nested.structOf()
		}
		fields = append(fields, reflect.StructField{Name: exportPrefix + n, Type: typ})
	}
	return reflect.StructOf(fields)
}

// Prefixes every field name the tree reads with exportPrefix.
func exportNames(root parse.Node) {
	for n := range nodes(root) {
		switch n := n.(type) {
		case *parse.FieldNode:
			export(n.Ident)
		case *parse.VariableNode:
			export(n.Ident[1:])
		case *parse.ChainNode:
			export(n.Field)
		}
	}
}

// Prefixes each name with exportPrefix.
func export(names []string) {
	for i := range names {
		names[i] = exportPrefix + names[i]
	}
}

// Yields n and every node below it, except a pipeline's declarations.
func nodes(n parse.Node) iter.Seq[parse.Node] {
	return func(yield func(parse.Node) bool) { walk(n, yield) }
}

// Yields n and the nodes below it until yield returns false, and reports
// whether it got that far.
func walk(n parse.Node, yield func(parse.Node) bool) bool {
	if !yield(n) {
		return false
	}
	for _, c := range children(n) {
		if !walk(c, yield) {
			return false
		}
	}
	return true
}

// Returns the nodes right below n, leaving out the absent ones.
func children(n parse.Node) []parse.Node {
	var c []parse.Node
	switch n := n.(type) {
	case *parse.ListNode:
		c = append(c, n.Nodes...)
	case *parse.ActionNode:
		c = append(c, n.Pipe)
	case *parse.TemplateNode:
		if n.Pipe != nil {
			c = append(c, n.Pipe)
		}
	case *parse.IfNode:
		c = append(c, &n.BranchNode)
	case *parse.WithNode:
		c = append(c, &n.BranchNode)
	case *parse.RangeNode:
		c = append(c, &n.BranchNode)
	case *parse.BranchNode:
		c = append(c, n.Pipe, n.List)
		if n.ElseList != nil {
			c = append(c, n.ElseList)
		}
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			c = append(c, cmd)
		}
	case *parse.CommandNode:
		c = append(c, n.Args...)
	case *parse.ChainNode:
		c = append(c, n.Node)
	}
	return c
}
