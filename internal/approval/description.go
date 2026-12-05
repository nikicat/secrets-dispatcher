package approval

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// A request's description being written, one "Label: value" line per field.
type description struct{ strings.Builder }

func (d *description) field(label, value string) {
	fmt.Fprintf(d, "%s: %s\n", label, value)
}

// Writes the lines indented by the given prefix, leaving out empty lines.
func (d *description) indented(prefix, text string) {
	for line := range strings.SplitSeq(text, "\n") {
		if line != "" {
			fmt.Fprintf(d, "%s%s\n", prefix, line)
		}
	}
}

// Returns the text without its last line break.
func (d *description) text() string { return strings.TrimSuffix(d.String(), "\n") }

func (d *description) attributes(attrs dbustypes.Attributes, indent string) {
	if len(attrs) == 0 {
		return
	}
	fmt.Fprintf(d, "%sAttributes:\n", indent)
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		fmt.Fprintf(d, "%s  %s: %s\n", indent, k, attrs[k])
	}
}

// Returns the collection of the first object, each object's label and path,
// and its attributes.
func (s SecretObjects) description() string {
	var d description
	if len(s) > 0 && s[0].Collection != nil {
		d.field("Collection", string(*s[0].Collection))
	}
	switch len(s) {
	case 0:
	case 1:
		d.field("Item", s[0].Label)
		d.field("Path", string(s[0].Path))
		d.attributes(s[0].Attributes, "")
	default:
		fmt.Fprintf(&d, "Items (%d):\n", len(s))
		for _, o := range s {
			fmt.Fprintf(&d, "  %s  %s\n", o.Label, o.Path)
			d.attributes(o.Attributes, "    ")
		}
	}
	return d.text()
}

func (p GetSecretPayload) Description() string { return p.Objects.description() }
func (p UnlockPayload) Description() string    { return p.Objects.description() }
func (p WritePayload) Description() string     { return p.objects().description() }
func (p DeletePayload) Description() string    { return p.objects().description() }

func (p SearchPayload) Description() string {
	if len(p.Attributes) == 0 {
		return "Searches every item."
	}
	var d description
	d.attributes(p.Attributes, "")
	return d.text()
}

func (p SSHSignPayload) Description() string {
	var d description
	d.field("Key", p.Fingerprint)
	if p.Comment != "" {
		d.field("Comment", p.Comment)
	}
	if p.Destination != nil {
		d.field("Host", *p.Destination)
	}
	return d.text()
}

// Returns the repository and the key, then the lines of the signed object's
// kind.
func (i *GPGSignInfo) Description() string {
	var d description
	d.field("Repository", string(i.RepoName))
	d.field("Key", string(i.KeyID))
	i.signed.describe(&d)
	return d.text()
}

// Writes the author, the committer when it is someone else, the parent, the
// message and the staged files.
func (c SignedCommit) describe(d *description) {
	d.field("Signing", "commit")
	d.field("Author", c.Author)
	if c.Committer != "" && c.Committer != c.Author {
		d.field("Committer", c.Committer)
	}
	if c.ParentHash != "" {
		d.field("Parent", string(c.ParentHash))
	}
	d.message(c.Message)
	fmt.Fprintf(d, "\nChanged files (%d):\n", len(c.ChangedFiles))
	for _, f := range c.ChangedFiles {
		fmt.Fprintf(d, "  %s\n", f)
	}
}

// Writes the tag's name, the tagger, the tagged object and the message.
func (t SignedTag) describe(d *description) {
	d.field("Signing", "annotated tag")
	if t.Name != "" {
		d.field("Tag", string(t.Name))
	}
	d.field("Tagger", t.Tagger)
	if t.Target != "" {
		d.field("Target", string(t.Target))
	}
	d.message(t.Message)
}

// Writes the pusher, the pushee and the ref updates.
func (p SignedPush) describe(d *description) {
	d.field("Signing", "signed push")
	d.field("Pusher", p.Pusher)
	if p.Pushee != "" {
		d.field("Pushee", string(p.Pushee))
	}
	d.WriteString("Ref updates:\n")
	d.indented("  ", p.RefUpdates)
}

// Writes a signed object's message indented, after a blank line.
func (d *description) message(msg string) {
	d.WriteString("\n")
	for line := range strings.SplitSeq(strings.TrimRight(msg, "\n"), "\n") {
		if line != "" {
			fmt.Fprintf(d, "    %s", line)
		}
		d.WriteString("\n")
	}
}
