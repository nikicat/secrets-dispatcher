package httpproxy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// A Go text/template that makes an approval's summary or description from a
// request, such as "Edit PR {{.repo}}#{{.pull_number}}" (ADR 0016).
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
	return errors.Join(o.Summary.check("summary", d), o.Description.check("description", d))
}

// Returns what the operation's templates make of the invocation's parameters
// and shown fields.
func (inv invocation) text() (approval.OperationText, error) {
	d := inv.op.textData()
	for _, p := range inv.params {
		d.set(string(p.Name), p.Text())
	}
	for _, f := range inv.shown {
		d.set(string(f.Path), f.Text())
	}
	return inv.op.text(d)
}

// Returns what the operation's templates make of d.
func (o Operation) text(d textData) (approval.OperationText, error) {
	summary, err := o.Summary.render(d)
	if err != nil {
		return approval.OperationText{}, err
	}
	description, err := o.Description.render(d)
	if err != nil {
		return approval.OperationText{}, err
	}
	return approval.OperationText{Summary: summary, Description: description}, nil
}

// Errors when the template reads a field chain that data does not have, in any
// branch or template it calls. The error starts with name.
func (t textTemplate) check(name string, data textData) error {
	if t.IsZero() {
		return nil
	}
	return textCheck{name: name, tmpl: t.tmpl}.template(t.tmpl, textDot{names: data})
}

// What dot holds where a template reads it: names, a value when names is nil,
// or anything.
type textDot struct {
	names textData
	any   bool
}

var anyDot = textDot{any: true}

// Returns what the field chain reads from dot, or false when dot does not have it.
func (d textDot) field(chain []string) (textDot, bool) {
	for _, n := range chain {
		if d.any {
			return d, true
		}
		v, ok := d.names[n]
		if !ok {
			return textDot{}, false
		}
		names, _ := v.(textData)
		d = textDot{names: names}
	}
	return d, true
}

// The variables in scope at a point of a template, by name. $ is one of them.
type textVars map[string]*textDot

// Declares the variables that the pipeline declares, each set to value. A
// variable that the pipeline assigns with = may hold anything after it.
func (v textVars) declare(p *parse.PipeNode, value textDot) {
	for _, d := range p.Decl {
		if p.IsAssign {
			*v[d.Ident[0]] = anyDot
		} else {
			v[d.Ident[0]] = &value
		}
	}
}

// A walk of a template's parse tree that checks its field chains.
type textCheck struct {
	name  string
	tmpl  *template.Template
	stack []string
}

// Checks the template t run with dot, which is also its $.
func (c textCheck) template(t *template.Template, dot textDot) error {
	c.stack = append(c.stack, t.Name())
	return c.list(t.Tree.Root, dot, textVars{"$": &dot})
}

func (c textCheck) list(l *parse.ListNode, dot textDot, vars textVars) error {
	if l == nil {
		return nil
	}
	for _, n := range l.Nodes {
		if err := c.node(n, dot, vars); err != nil {
			return err
		}
	}
	return nil
}

func (c textCheck) node(n parse.Node, dot textDot, vars textVars) error {
	switch n := n.(type) {
	case *parse.ActionNode:
		value, err := c.pipe(n.Pipe, dot, vars)
		vars.declare(n.Pipe, value)
		return err
	case *parse.TemplateNode:
		value, err := c.pipe(n.Pipe, dot, vars)
		if err != nil {
			return err
		}
		return c.call(n.Name, value)
	case *parse.IfNode:
		return c.branch(&n.BranchNode, dot, vars, func(value textDot) (textDot, textDot) { return dot, value })
	case *parse.WithNode:
		return c.branch(&n.BranchNode, dot, vars, func(value textDot) (textDot, textDot) { return value, value })
	case *parse.RangeNode:
		return c.branch(&n.BranchNode, dot, vars, func(textDot) (textDot, textDot) { return anyDot, anyDot })
	}
	return nil
}

// Checks the template called name with dot, unless the walk is already in it.
func (c textCheck) call(name string, dot textDot) error {
	t := c.tmpl.Lookup(name)
	if t == nil || slices.Contains(c.stack, name) {
		return nil
	}
	return c.template(t, dot)
}

// Checks a branch. Its body reads the dot and the variable that scope makes of
// the pipeline's value. Its else reads the outer dot and the same variable.
func (c textCheck) branch(b *parse.BranchNode, dot textDot, vars textVars, scope func(value textDot) (dot, variable textDot)) error {
	value, err := c.pipe(b.Pipe, dot, vars)
	if err != nil {
		return err
	}
	in, variable := scope(value)
	vars = maps.Clone(vars)
	vars.declare(b.Pipe, variable)
	if err := c.list(b.List, in, maps.Clone(vars)); err != nil {
		return err
	}
	return c.list(b.ElseList, dot, vars)
}

// Returns what the pipeline yields when it is one argument, or anything.
func (c textCheck) pipe(p *parse.PipeNode, dot textDot, vars textVars) (textDot, error) {
	value := anyDot
	if p == nil {
		return value, nil
	}
	for _, cmd := range p.Cmds {
		for _, a := range cmd.Args {
			v, err := c.arg(a, dot, vars)
			if err != nil {
				return anyDot, err
			}
			if len(p.Cmds) == 1 && len(cmd.Args) == 1 {
				value = v
			}
		}
	}
	return value, nil
}

// Returns what the argument reads, or anything when that is not known before
// the template runs.
func (c textCheck) arg(n parse.Node, dot textDot, vars textVars) (textDot, error) {
	switch n := n.(type) {
	case *parse.DotNode:
		return dot, nil
	case *parse.FieldNode:
		return c.read(dot, n.Ident, n)
	case *parse.VariableNode:
		return c.read(*vars[n.Ident[0]], n.Ident[1:], n)
	case *parse.ChainNode:
		_, err := c.arg(n.Node, dot, vars)
		return anyDot, err
	case *parse.PipeNode:
		value, err := c.pipe(n, dot, vars)
		vars.declare(n, value)
		return anyDot, err
	}
	return anyDot, nil
}

func (c textCheck) read(dot textDot, chain []string, n parse.Node) (textDot, error) {
	d, ok := dot.field(chain)
	if !ok {
		return d, fmt.Errorf("%s reads %s, which the operation does not declare", c.name, n)
	}
	return d, nil
}
