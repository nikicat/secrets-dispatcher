package approval

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Names an operation, such as secret.read or github.issues.comment
// (docs/ARCHITECTURE.md, Terms; ADR 0020).
type OperationName string

// The operations that the dispatcher itself declares (ADR 0020). An API that
// the HTTP proxy serves declares its own (ADR 0019).
const (
	OperationSecretRead    OperationName = "secret.read"
	OperationSecretUnlock  OperationName = "secret.unlock"
	OperationSecretWrite   OperationName = "secret.write"
	OperationSecretDelete  OperationName = "secret.delete"
	OperationSecretSearch  OperationName = "secret.search"
	OperationSSHSign       OperationName = "ssh.sign"
	OperationGPGSignCommit OperationName = "gpg.sign.commit"
	OperationGPGSignTag    OperationName = "gpg.sign.tag"
	OperationGPGSignPush   OperationName = "gpg.sign.push"
)

var operationNameFormat = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// Errors when the text is not words of letters, digits, dashes and
// underscores, joined by dots.
func (n *OperationName) UnmarshalText(text []byte) error {
	if !operationNameFormat.Match(text) {
		return fmt.Errorf("invalid operation name %q: must match %s", text, operationNameFormat)
	}
	*n = OperationName(text)
	return nil
}

// Names a parameter of an operation, such as owner, or attributes.service for
// an item's attribute.
type ParamName string

var paramNameFormat = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\..+)?$`)

// Errors when the text is not an identifier, optionally followed by a dot and
// a key, as in attributes.xdg:schema.
func (n *ParamName) UnmarshalText(text []byte) error {
	if !paramNameFormat.Match(text) {
		return fmt.Errorf("invalid parameter name %q: must match %s", text, paramNameFormat)
	}
	*n = ParamName(text)
	return nil
}

// The parameters of the items of a Secret Service operation. An item's
// attribute is the parameter attributes.<key>.
const (
	ParamItem       ParamName = "item"
	ParamCollection ParamName = "collection"
	ParamLabel      ParamName = "label"
	ParamKey        ParamName = "key"
	ParamHost       ParamName = "host"
	ParamRepo       ParamName = "repo"
	ParamRef        ParamName = "ref"
	attributesParam           = "attributes."
)

// Returns the parameter of the item attribute with the key.
func AttributeParam(key dbus.AttributeName) ParamName {
	return ParamName(attributesParam + string(key))
}

// Returns one parameter per attribute, sorted by key.
func attributeParams(attrs dbus.Attributes) Params {
	var ps Params
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		ps = append(ps, Param{Name: AttributeParam(k), Values: []string{attrs[k]}})
	}
	return ps
}

// A parameter of a request's operation and its values. A request about
// several items has one value per item, and a git push one per ref.
type Param struct {
	Name   ParamName `json:"name"`
	Values []string  `json:"values"`
}

// Returns the values as text, joined by ", ".
func (p Param) Text() string { return strings.Join(p.Values, ", ") }

// The parameters of a request's operation, in the order the operation lists
// them.
type Params []Param

// Returns the values of the named parameter, or none when there is no such
// parameter.
func (ps Params) Values(name ParamName) []string {
	i := slices.IndexFunc(ps, func(p Param) bool { return p.Name == name })
	if i < 0 {
		return nil
	}
	return ps[i].Values
}

// Returns the parameters other than the named ones.
func (ps Params) without(names ...ParamName) Params {
	return slices.DeleteFunc(slices.Clone(ps), func(p Param) bool { return slices.Contains(names, p.Name) })
}

// Returns the parameters as name=value words, values joined by commas.
func (ps Params) String() string {
	words := make([]string, len(ps))
	for i, p := range ps {
		words[i] = string(p.Name) + "=" + strings.Join(p.Values, ",")
	}
	return strings.Join(words, " ")
}

// Alternative globs: a value matches them when it matches at least one.
// Config spells one glob as a scalar and several as a list (ADR 0019).
type Globs []Glob

// Checks whether any glob matches s.
func (gs Globs) Matches(s string) bool {
	return slices.ContainsFunc(gs, func(g Glob) bool { return g.Matches(s) })
}

// Checks whether gs is empty or matches s.
func (gs Globs) Admits(s string) bool { return len(gs) == 0 || gs.Matches(s) }

// Errors when a glob is unset.
func (gs Globs) check() error {
	if slices.ContainsFunc(gs, Glob.IsZero) {
		return errEmptyGlob
	}
	return nil
}

// Errors when a glob is malformed. An empty one matches only the empty
// string, as LiteralGlob makes it. Rule.Validate refuses it in config.
func (gs *Globs) UnmarshalYAML(node *yaml.Node) error {
	var texts []string
	if node.Kind == yaml.ScalarNode {
		texts = []string{node.Value}
	} else if err := node.Decode(&texts); err != nil {
		return err
	}
	return gs.parse(texts)
}

// Errors as UnmarshalYAML does.
func (gs *Globs) UnmarshalJSON(data []byte) error {
	var texts []string
	if err := json.Unmarshal(data, &texts); err != nil {
		var one string
		if json.Unmarshal(data, &one) != nil {
			return err
		}
		texts = []string{one}
	}
	return gs.parse(texts)
}

func (gs *Globs) parse(texts []string) error {
	*gs = make(Globs, len(texts))
	for i, text := range texts {
		if text == "" {
			continue
		}
		g, err := ParseGlob(text)
		if err != nil {
			return err
		}
		(*gs)[i] = g
	}
	return nil
}

// Returns the glob that matches only s. The glob of the empty string is the
// zero Glob, which matches only the empty string.
func LiteralGlob(s string) Glob {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return Glob{pattern: b.String()}
}

// Returns the globs that match only the names, one glob per name.
func LiteralGlobs(names ...string) Globs {
	gs := make(Globs, len(names))
	for i, n := range names {
		gs[i] = LiteralGlob(n)
	}
	return gs
}
