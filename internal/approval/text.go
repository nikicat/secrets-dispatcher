package approval

import (
	"fmt"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// The most characters of an action and of a target, the most lines of a
// description, and the most characters of each line (ADR 0021).
const (
	maxActionRunes      = 40
	maxTargetRunes      = 80
	maxDescriptionLines = 5
	maxLineRunes        = 100
)

// What a request does, such as "Merge PR": one line, at most maxActionRunes
// long (ADR 0021).
type Action struct{ text string }

func NewAction(s string) Action { return Action{strs.Truncate(strs.OneLine(s), maxActionRunes)} }

func (a Action) String() string                   { return a.text }
func (a Action) IsZero() bool                     { return a.text == "" }
func (a Action) MarshalText() ([]byte, error)     { return []byte(a.text), nil }
func (a *Action) UnmarshalText(text []byte) error { *a = NewAction(string(text)); return nil }

// Returns the action on the target as one line, such as "Merge PR alice/x#42".
func (a Action) On(t TargetName) string { return strings.TrimSpace(a.text + " " + t.text) }

// The full name of what a request acts on, which stands on its own, such as
// alice/x#42: one line, at most maxTargetRunes long (ADR 0021).
type TargetName struct{ text string }

func NewTargetName(s string) TargetName {
	return TargetName{strs.Truncate(strs.OneLine(s), maxTargetRunes)}
}

func (t TargetName) String() string                   { return t.text }
func (t TargetName) IsZero() bool                     { return t.text == "" }
func (t TargetName) MarshalText() ([]byte, error)     { return []byte(t.text), nil }
func (t *TargetName) UnmarshalText(text []byte) error { *t = NewTargetName(string(text)); return nil }

// The lines besides the action and the target that decide a request's answer,
// such as "Author: Alice" (ADR 0021). Past maxDescriptionLines, the last line
// says how many it leaves out.
type Description struct{ lines []string }

// Returns a line per line of the text, trimmed. Blank lines are left out.
func DescriptionOf(text string) Description {
	var d Description
	d.addLines(text)
	return d
}

// Adds the value as one line cut to maxLineRunes, or nothing when it is blank.
func (d *Description) line(value string) {
	if value = strs.OneLine(value); value != "" {
		d.lines = append(d.lines, strs.Truncate(value, maxLineRunes))
	}
}

// Adds the value after its label as one line, or nothing when the value is empty.
func (d *Description) field(label, value string) {
	if value != "" {
		d.line(label + ": " + value)
	}
}

// Adds a line per line of the text. Blank lines are left out.
func (d *Description) addLines(text string) {
	for line := range strings.SplitSeq(text, "\n") {
		d.line(line)
	}
}

// Returns at most maxDescriptionLines lines, one per line, the last saying how
// many it leaves out.
func (d Description) String() string {
	lines := d.lines
	if len(lines) > maxDescriptionLines {
		kept := lines[: maxDescriptionLines-1 : maxDescriptionLines-1]
		lines = append(kept, fmt.Sprintf("… %d more", len(lines)-len(kept)))
	}
	return strings.Join(lines, "\n")
}

func (d Description) IsZero() bool                     { return len(d.lines) == 0 }
func (d Description) MarshalText() ([]byte, error)     { return []byte(d.String()), nil }
func (d *Description) UnmarshalText(text []byte) error { *d = DescriptionOf(string(text)); return nil }

// Returns a line per field, labelled with the field's path.
func (sf ShownFields) Description() Description {
	var d Description
	for _, f := range sf {
		d.field(string(f.Path), f.Text())
	}
	return d
}

// Returns the label of the one object, or how many there are.
func (s SecretObjects) targetName() TargetName {
	if len(s) == 1 {
		return NewTargetName(s[0].DisplayLabel())
	}
	if len(s) == 0 {
		return TargetName{}
	}
	return NewTargetName(fmt.Sprintf("%d items", len(s)))
}

// Returns the collection and the attributes of the one object, or the
// collection and each object's label and attributes.
func (s SecretObjects) description() Description {
	var d Description
	if len(s) > 0 && s[0].Collection != nil {
		d.field("Collection", string(*s[0].Collection))
	}
	if len(s) == 1 {
		d.field("Attributes", s[0].Attributes.String())
		return d
	}
	for _, o := range s {
		if len(o.Attributes) == 0 {
			d.line(o.DisplayLabel())
		} else {
			d.line(o.DisplayLabel() + " (" + o.Attributes.String() + ")")
		}
	}
	return d
}

func (GetSecretPayload) Action() Action             { return NewAction("Read secret") }
func (p GetSecretPayload) Target() TargetName       { return p.Objects.targetName() }
func (p GetSecretPayload) Description() Description { return p.Objects.description() }
func (UnlockPayload) Action() Action                { return NewAction("Unlock") }
func (p UnlockPayload) Target() TargetName          { return p.Objects.targetName() }
func (p UnlockPayload) Description() Description    { return p.Objects.description() }
func (WritePayload) Action() Action                 { return NewAction("Write secret") }
func (p WritePayload) Target() TargetName           { return p.objects().targetName() }
func (p WritePayload) Description() Description     { return p.objects().description() }
func (DeletePayload) Action() Action                { return NewAction("Delete secret") }
func (p DeletePayload) Target() TargetName          { return p.objects().targetName() }
func (p DeletePayload) Description() Description    { return p.objects().description() }
func (SearchPayload) Action() Action                { return NewAction("Search secrets") }
func (p SearchPayload) Target() TargetName          { return NewTargetName(p.Attributes.String()) }

// Says that the search reaches every item when it names no attribute.
func (p SearchPayload) Description() Description {
	var d Description
	if len(p.Attributes) == 0 {
		d.line("Searches every item.")
	}
	return d
}

func (SSHSignPayload) Action() Action { return NewAction("SSH sign") }

// Returns the key's comment, or else its fingerprint.
func (p SSHSignPayload) Target() TargetName {
	if p.Comment != "" {
		return NewTargetName(p.Comment)
	}
	return NewTargetName(p.Fingerprint)
}

// Returns the fingerprint when the target is the comment, and the host.
func (p SSHSignPayload) Description() Description {
	var d Description
	if p.Comment != "" {
		d.field("Key", p.Fingerprint)
	}
	d.field("Host", p.Destination)
	return d
}

func (i *GPGSignInfo) Action() Action     { return NewAction(i.signed.action()) }
func (i *GPGSignInfo) Target() TargetName { return NewTargetName(string(i.RepoName)) }

// Returns the lines that the signed object's kind decides.
func (i *GPGSignInfo) Description() Description {
	var d Description
	i.signed.describe(&d)
	return d
}

func (c SignedCommit) describe(d *Description) {
	d.line(c.Subject())
	d.field("Author", c.Author)
	if c.Committer != c.Author {
		d.field("Committer", c.Committer)
	}
	if len(c.ChangedFiles) > 0 {
		d.field(fmt.Sprintf("Files (%d)", len(c.ChangedFiles)), strings.Join(strs.Of(c.ChangedFiles), ", "))
	}
}

func (t SignedTag) describe(d *Description) {
	d.line(t.Subject())
	d.field("Tag", string(t.Name))
	d.field("Tagger", t.Tagger)
}

func (p SignedPush) describe(d *Description) {
	d.field("Pushee", string(p.Pushee))
	d.field("Pusher", p.Pusher)
	d.addLines(p.RefUpdates)
}
