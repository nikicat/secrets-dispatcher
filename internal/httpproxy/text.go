package httpproxy

import (
	"errors"

	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// Returns the names that the operation's templates may read: its path's
// parameters and its shown fields, each empty.
func (o Operation) templateValues() texttmpl.Values {
	d := texttmpl.Values{}
	for _, name := range o.URL.Path.params() {
		d.Set(texttmpl.Name(name), "")
	}
	for _, path := range o.Show {
		d.Set(texttmpl.Name(path), "")
	}
	return d
}

// Errors when a template reads a name that the operation does not declare.
func (o Operation) checkText() error {
	d := o.templateValues()
	var errs []error
	for name, t := range o.Templates() {
		errs = append(errs, t.Check(name, d))
	}
	return errors.Join(errs...)
}

// Returns the invocation's parameters and shown fields by the names that the
// operation's templates read.
func (inv invocation) templateValues() texttmpl.Values {
	d := inv.op.templateValues()
	for _, p := range inv.params {
		d.Set(texttmpl.Name(p.Name), p.Text())
	}
	for _, f := range inv.shown {
		d.Set(texttmpl.Name(f.Path), f.Text())
	}
	return d
}
