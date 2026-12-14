// Package texttmpl holds Go text templates that are checked, before they run,
// against the values they may read.
package texttmpl

import (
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

// A Go text/template, such as "{{.a}}/{{.b}}". Reading a value that the
// data lacks is an error, not "<no value>".
type Template struct {
	text string
	tmpl *template.Template
	// The text of the definitions that With gave it.
	defs string
}

// The functions a template may call besides the builtins.
var funcs = template.FuncMap{
	"cut":       func(n int, s string) string { return strs.Truncate(s, n) },
	"plural":    plural,
	oneLineFunc: strs.OneLine,
	lookupFunc:  NoLookups{}.Lookup,
}

const (
	oneLineFunc = "oneLine"
	lookupFunc  = "lookup"
)

// What a template's lookup calls go to. lookup is the one function whose
// meaning the caller supplies.
type Lookuper interface {
	// Returns what the named lookup answers for the arguments.
	Lookup(name LookupName, args ...string) (string, error)
}

// The quoted name that a template passes to lookup.
type LookupName string

// The Lookuper of a template that may not call lookup.
type NoLookups struct{}

func (NoLookups) Lookup(name LookupName, _ ...string) (string, error) {
	return "", fmt.Errorf("lookup %q cannot be called here", name)
}

func (t Template) String() string               { return t.text }
func (t Template) IsZero() bool                 { return t.text == "" }
func (t Template) MarshalText() ([]byte, error) { return []byte(t.text), nil }

// Returns t, or def when t is the zero template.
func (t Template) Or(def Template) Template {
	if t.IsZero() {
		return def
	}
	return t
}

func (t *Template) UnmarshalText(text []byte) error {
	var err error
	*t, err = Parse(string(text))
	return err
}

// Errors when the text does not parse as a template.
func Parse(text string) (Template, error) {
	t := Template{text: text}
	var err error
	t.tmpl, err = t.parse("")
	if err != nil {
		return Template{}, err
	}
	return t, nil
}

// Returns the template with each template that defs defines and its own text
// does not, so that it can call them.
func (t Template) With(defs Template) Template {
	if t.IsZero() {
		return t
	}
	t.defs = defs.text
	var err error
	if t.tmpl, err = t.parse(""); err != nil {
		panic(fmt.Sprintf("parsed text no longer parses: %v", err))
	}
	return t
}

// Returns a fresh parse of the template, named name, with each template that
// defs defines and its own text does not.
func (t Template) parse(name string) (*template.Template, error) {
	tmpl, err := template.New(name).Option("missingkey=error").Funcs(funcs).Parse(t.text)
	if err != nil || t.defs == "" {
		return tmpl, err
	}
	defs, err := template.New("").Funcs(funcs).Parse(t.defs)
	if err != nil {
		return nil, err
	}
	for _, d := range defs.Templates() {
		if d.Name() != "" && tmpl.Lookup(d.Name()) == nil {
			if _, err := tmpl.AddParseTree(d.Name(), d.Tree); err != nil {
				return nil, err
			}
		}
	}
	return tmpl, nil
}

// Returns a template that writes each named value that is not empty, joined
// by sep.
func Joined[N ~string](names []N, sep string) Template {
	var b strings.Builder
	b.WriteString(`{{$sep := ""}}`)
	for _, n := range names {
		fmt.Fprintf(&b, "{{with (%s)}}{{$sep}}{{.}}{{$sep = %s}}{{end}}", Name(n).index(), strconv.Quote(sep))
	}
	return mustParse(b.String())
}

// Returns a template that writes a "label: value" line for each named value
// that the data has, with the value on one line.
func Labelled(names []LabelledName) Template {
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "{{with (%s)}}{{%s}}: {{%s .}}\n{{end}}", n.Name.index(), strconv.Quote(n.Label), oneLineFunc)
	}
	return mustParse(b.String())
}

type LabelledName struct {
	Label string
	Name  Name
}

// Panics when the text, which this package wrote, does not parse.
func mustParse(text string) Template {
	t, err := Parse(text)
	if err != nil {
		panic(err)
	}
	return t
}

// Returns the text the template makes of data, or "" for the zero template.
// Its lookup calls go to l.
func (t Template) Render(data Values, l Lookuper) (string, error) {
	if t.IsZero() {
		return "", nil
	}
	tmpl, err := t.tmpl.Clone()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = tmpl.Funcs(template.FuncMap{lookupFunc: l.Lookup}).Execute(&b, data)
	return b.String(), err
}

// A call of lookup in a template.
type LookupCall struct {
	Name     LookupName
	ArgCount int
}

// Returns the template's lookup calls. Errors when a call's first argument is
// not a quoted name.
func (t Template) LookupCalls() ([]LookupCall, error) {
	var calls []LookupCall
	var errs []error
	for call, err := range t.lookupCalls() {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		calls = append(calls, call)
	}
	return calls, errors.Join(errs...)
}

// Checks whether any command of the template calls lookup, with a quoted name
// or not.
func (t Template) CallsLookup() bool {
	for range t.lookupCalls() {
		return true
	}
	return false
}

// Yields the lookup call, or its error, of each command of the template that
// calls lookup.
func (t Template) lookupCalls() iter.Seq2[LookupCall, error] {
	return func(yield func(LookupCall, error) bool) {
		if t.IsZero() {
			return
		}
		for _, tt := range t.tmpl.Templates() {
			for cmd, piped := range commands(tt.Root) {
				if call, ok, err := lookupCallOf(cmd, piped); ok && !yield(call, err) {
					return
				}
			}
		}
	}
}

// Returns the lookup call that cmd makes, and whether cmd calls lookup. A value
// piped into cmd is one argument more. Errors when cmd calls lookup without a
// quoted name first.
func lookupCallOf(cmd *parse.CommandNode, piped bool) (LookupCall, bool, error) {
	if id, ok := cmd.Args[0].(*parse.IdentifierNode); !ok || id.Ident != lookupFunc {
		return LookupCall{}, false, nil
	}
	var name *parse.StringNode
	if len(cmd.Args) > 1 {
		name, _ = cmd.Args[1].(*parse.StringNode)
	}
	if name == nil {
		return LookupCall{}, true, fmt.Errorf("%s needs a quoted lookup name first", lookupFunc)
	}
	args := len(cmd.Args) - 2
	if piped {
		args++
	}
	return LookupCall{LookupName(name.Text), args}, true, nil
}

// Yields each command below root, and whether a value is piped into it.
func commands(root parse.Node) iter.Seq2[*parse.CommandNode, bool] {
	return func(yield func(*parse.CommandNode, bool) bool) {
		for n := range nodes(root) {
			pipe, ok := n.(*parse.PipeNode)
			if !ok {
				continue
			}
			for i, cmd := range pipe.Cmds {
				if !yield(cmd, i > 0) {
					return
				}
			}
		}
	}
}

// The values that a text template reads, by name.
type Values map[string]any

// Sets the value under the name, nesting a dotted name.
func (d Values) Set(name Name, value string) {
	names := name.parts()
	m := d
	for _, n := range names[:len(names)-1] {
		next, ok := m[n].(Values)
		if !ok {
			next = Values{}
			m[n] = next
		}
		m = next
	}
	m[names[len(names)-1]] = value
}

// A name that a text template reads. A dotted name is nested.
type Name string

func (n Name) parts() []string { return strings.Split(string(n), ".") }

// Returns the name's first segment, such as a for a.b.c.
func (n Name) Root() Name { return Name(n.parts()[0]) }

// Returns the dotted name of the given path inside the value that the receiver
// names, such as b.c for b and c.
func (n Name) Nested(path Name) Name { return n + "." + path }

// Returns a template expression that reads what Values.Set stored under the
// name, such as index . "a" "b".
func (n Name) index() string {
	keys := n.parts()
	for i, k := range keys {
		keys[i] = strconv.Quote(k)
	}
	return "index . " + strings.Join(keys, " ")
}

// Errors when the template, run with data, would read a value that data lacks,
// in any branch, or would call a function or template wrongly. The error refers
// to the template as templateName.
func (t Template) Check(templateName string, data Values) error {
	if t.IsZero() {
		return nil
	}
	c, err := t.exportedCopy(templateName)
	if err != nil {
		return err
	}
	if err := templatecheck.CheckText(c, reflect.New(data.checkType()).Elem().Interface()); err != nil {
		return errors.New(exportedName.ReplaceAllString(err.Error(), "$1"))
	}
	return nil
}

// Returns a fresh parse of the template whose names all start with
// exportPrefix. Tree.Copy would share a chain's operand with t.
func (t Template) exportedCopy(templateName string) (*template.Template, error) {
	c, err := t.parse(templateName)
	if err != nil {
		return nil, err
	}
	for _, tt := range c.Templates() {
		exportNames(tt.Tree.Root)
	}
	return c, nil
}

// Starts every name in the copy that templatecheck checks, since templatecheck
// reads only exported fields.
const exportPrefix = "X"

// A name in a templatecheck error, as exportNames spelled it.
var exportedName = regexp.MustCompile(`\b` + regexp.QuoteMeta(exportPrefix) + `(\w)`)

// Returns one when n is 1, and many otherwise.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Returns a struct type with an exported field for each name, of the type that
// typeOf gives its value.
func (d Values) checkType() reflect.Type {
	var fields []reflect.StructField
	for _, n := range slices.Sorted(maps.Keys(d)) {
		fields = append(fields, reflect.StructField{Name: exportPrefix + n, Type: typeOf(d[n])})
	}
	return reflect.StructOf(fields)
}

// A list of records that a template ranges over. It is checked against its
// first record.
type Records []Values

func (r Records) checkType() reflect.Type {
	if len(r) == 0 {
		return reflect.TypeFor[[]struct{}]()
	}
	return reflect.SliceOf(r[0].checkType())
}

// A value whose check type is not its Go type.
type checked interface{ checkType() reflect.Type }

// Returns the type a value is checked as: string for nil.
func typeOf(v any) reflect.Type {
	if c, ok := v.(checked); ok {
		return c.checkType()
	}
	if v == nil {
		return reflect.TypeFor[string]()
	}
	return reflect.TypeOf(v)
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
