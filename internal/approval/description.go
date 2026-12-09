package approval

import (
	"fmt"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// The most lines of a description, and the most characters of each line.
const (
	maxDescriptionLines     = 5
	maxDescriptionLineRunes = 100
)

// A request's description being written: the facts that the summary lacks and
// that decide whether to approve, deny, or open the details (ADR 0016).
type description struct{ lines []string }

func (d *description) line(text string) {
	d.lines = append(d.lines, strs.Truncate(text, maxDescriptionLineRunes))
}

func (d *description) field(label, value string) {
	if value != "" {
		d.line(label + ": " + value)
	}
}

// Writes each line of the text, leaving out empty lines.
func (d *description) text(text string) {
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			d.line(line)
		}
	}
}

// Returns the lines, the last of maxDescriptionLines saying how many it leaves
// out.
func (d *description) String() string {
	lines := d.lines
	if len(lines) > maxDescriptionLines {
		lines = append(lines[:maxDescriptionLines-1:maxDescriptionLines-1], fmt.Sprintf("… %d more", len(d.lines)-maxDescriptionLines+1))
	}
	return strings.Join(lines, "\n")
}

// Returns the collection of the first object, and each object's attributes,
// after its label when there are several.
func (s SecretObjects) description() string {
	var d description
	if len(s) > 0 && s[0].Collection != nil {
		d.field("Collection", string(*s[0].Collection))
	}
	if len(s) == 1 {
		d.field("Attributes", s[0].Attributes.String())
		return d.String()
	}
	for _, o := range s {
		if len(o.Attributes) == 0 {
			d.line(o.DisplayLabel())
		} else {
			d.line(o.DisplayLabel() + " (" + o.Attributes.String() + ")")
		}
	}
	return d.String()
}

func (p GetSecretPayload) Description() string { return p.Objects.description() }
func (p UnlockPayload) Description() string    { return p.Objects.description() }
func (p WritePayload) Description() string     { return p.objects().description() }
func (p DeletePayload) Description() string    { return p.objects().description() }

// Returns "" for attributes, which the summary names, and says so when it
// searches every item.
func (p SearchPayload) Description() string {
	if len(p.Attributes) == 0 {
		return "Searches every item."
	}
	return ""
}

// Returns the key's fingerprint when the summary shows its comment instead.
func (p SSHSignPayload) Description() string {
	if p.Comment == "" {
		return ""
	}
	var d description
	d.field("Key", p.Fingerprint)
	return d.String()
}

// Returns the whole subject when the summary cuts it.
func (i *GPGSignInfo) Description() string {
	var d description
	if subject := i.signed.Subject(); subject != "" && summaryCuts(i.summaryText()) {
		d.line(subject)
	}
	i.signed.describe(&d)
	return d.String()
}

// Writes the author, the committer when it is someone else, and the staged
// files.
func (c SignedCommit) describe(d *description) {
	d.field("Author", c.Author)
	if c.Committer != c.Author {
		d.field("Committer", c.Committer)
	}
	if len(c.ChangedFiles) > 0 {
		d.line(fmt.Sprintf("Files (%d): %s", len(c.ChangedFiles), strings.Join(strs.Of(c.ChangedFiles), ", ")))
	}
}

// Writes the tag's name and the tagger.
func (t SignedTag) describe(d *description) {
	d.field("Tag", string(t.Name))
	d.field("Tagger", t.Tagger)
}

// Writes the pushee, the pusher and the ref updates.
func (p SignedPush) describe(d *description) {
	d.field("Pushee", string(p.Pushee))
	d.field("Pusher", p.Pusher)
	d.text(p.RefUpdates)
}
