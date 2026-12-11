package approval

import (
	"cmp"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

// The most characters of an action and of a target, the most lines of a
// description, and the most characters of each line (ADR 0021).
const (
	maxActionRunes      = 40
	maxTargetRunes      = 80
	maxDescriptionLines = 5
	maxLineRunes        = 100
)

// One line of text, cut to a bound.
type oneLine struct{ text string }

func newOneLine(s string, maxRunes int) oneLine {
	return oneLine{strs.Truncate(strs.OneLine(s), maxRunes)}
}

func (l oneLine) String() string               { return l.text }
func (l oneLine) IsZero() bool                 { return l.text == "" }
func (l oneLine) MarshalText() ([]byte, error) { return []byte(l.text), nil }

// What a request does, such as "Merge PR". It is one line of at most
// maxActionRunes characters (ADR 0021).
type Action struct{ oneLine }

func NewAction(s string) Action { return Action{newOneLine(s, maxActionRunes)} }

func (a *Action) UnmarshalText(text []byte) error { *a = NewAction(string(text)); return nil }

// Returns the action on the target as one line, such as "Merge PR alice/x#42".
func (a Action) On(t TargetName) string { return strings.TrimSpace(a.text + " " + t.text) }

// The full name of what a request acts on, such as alice/x#42. It reads on its
// own, without the description, and is one line of at most maxTargetRunes
// characters (ADR 0021).
type TargetName struct{ oneLine }

func NewTargetName(s string) TargetName { return TargetName{newOneLine(s, maxTargetRunes)} }

func (t *TargetName) UnmarshalText(text []byte) error { *t = NewTargetName(string(text)); return nil }

// The lines besides the action and the target that decide a request's answer,
// such as "Author: Alice" (ADR 0021). Past maxDescriptionLines, the last line
// says how many it leaves out.
type Description struct{ lines []string }

// Returns a line per line of the text. Blank lines are left out.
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

// Adds the lines of the text as DescriptionOf reads them.
func (d *Description) addLines(text string) {
	for line := range strings.SplitSeq(text, "\n") {
		d.line(line)
	}
}

// Returns the lines joined by line breaks.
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

// Returns the collection of the first object, and a record per object.
func (s SecretObjects) textValues() texttmpl.Values {
	v := texttmpl.Values{"collection": ""}
	if len(s) > 0 && s[0].Collection != nil {
		v["collection"] = string(*s[0].Collection)
	}
	items := make(texttmpl.Records, len(s))
	for i, o := range s {
		items[i] = texttmpl.Values{"path": string(o.Path), "label": o.Label, "attributes": map[string]string(o.Attributes)}
	}
	v["items"] = items
	return v
}

func (p GetSecretPayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.Objects.textValues())
}

func (p UnlockPayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.Objects.textValues())
}

func (p WritePayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.objects().textValues())
}

func (p DeletePayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.objects().textValues())
}

func (p SearchPayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.textValues())
}

func (p SearchPayload) textValues() texttmpl.Values {
	return texttmpl.Values{"attributes": map[string]string(p.Attributes)}
}

func (p SSHSignPayload) text(ts OperationTemplates) Text {
	return ts.render(p.Operation(), p.textValues())
}

func (p SSHSignPayload) textValues() texttmpl.Values {
	return texttmpl.Values{"fingerprint": p.Fingerprint, "comment": p.Comment, "host": p.Destination}
}

func (i *GPGSignInfo) text(ts OperationTemplates) Text {
	return ts.render(i.Operation(), i.textValues())
}

// Returns the repository and the values that the signed object's kind has.
func (i *GPGSignInfo) textValues() texttmpl.Values {
	v := i.signed.textValues()
	v["repo"] = string(i.RepoName)
	return v
}

// The staged change is the client's report, not a part of the commit
// (ADR 0008).
func (c SignedCommit) textValues() texttmpl.Values {
	v := texttmpl.Values{"subject": c.Subject(), "message": c.Message, "author": c.Author, "committer": c.Committer}
	v["staged"] = texttmpl.Values{
		"files": strs.Of(c.Staged.Files), "insertions": c.Staged.Stat.Insertions, "deletions": c.Staged.Stat.Deletions,
	}
	return v
}

func (t SignedTag) textValues() texttmpl.Values {
	return texttmpl.Values{"subject": t.Subject(), "message": t.Message, "tag": string(t.Name), "tagger": t.Tagger, "object": string(t.Target)}
}

// Returns a record per ref update: its old and new object, and its ref.
func (p SignedPush) textValues() texttmpl.Values {
	updates := texttmpl.Records{}
	for line := range strings.Lines(p.RefUpdates) {
		if f := strings.Fields(line); len(f) == 3 {
			updates = append(updates, texttmpl.Values{"old": f[0], "new": f[1], "ref": f[2]})
		}
	}
	return texttmpl.Values{"pushee": string(p.Pushee), "pusher": p.Pusher, "ref_updates": updates}
}

// The templates that write a request's action, target and description
// (ADR 0021, ADR 0024).
type TextTemplates struct {
	Action      texttmpl.Template `yaml:"action,omitempty"`
	Target      texttmpl.Template `yaml:"target,omitempty"`
	Description texttmpl.Template `yaml:"description,omitempty"`
}

// Returns t, with each template that t does not set taken from def (ADR 0024).
func (t TextTemplates) or(def TextTemplates) TextTemplates {
	return TextTemplates{t.Action.Or(def.Action), t.Target.Or(def.Target), t.Description.Or(def.Description)}
}

// Yields each template with its yaml key.
func (t TextTemplates) Templates() iter.Seq2[string, texttmpl.Template] {
	return func(yield func(string, texttmpl.Template) bool) {
		_ = yield("action", t.Action) && yield("target", t.Target) && yield("description", t.Description)
	}
}

// Returns the text that t makes of the values for operation op. The templates'
// lookup calls go to l. A template that fails or makes only whitespace gives
// way to fallback's, and a blank action to op's name (ADR 0021, ADR 0024). A
// failure is logged.
func (t TextTemplates) Render(op OperationName, values texttmpl.Values, l texttmpl.Lookuper, fallback TextTemplates) Text {
	text := func(own, def texttmpl.Template) string {
		// Compact renders a template that is its own fallback once.
		for _, tmpl := range slices.Compact([]texttmpl.Template{own, def}) {
			s, err := tmpl.Render(values, l)
			if err != nil {
				slog.Warn("an operation's template failed; the approval shows the default text", "operation", op, "error", err)
			} else if strings.TrimSpace(s) != "" {
				return s
			}
		}
		return ""
	}
	return Text{
		Action:      NewAction(cmp.Or(text(t.Action, fallback.Action), string(op))),
		Target:      NewTargetName(text(t.Target, fallback.Target)),
		Description: DescriptionOf(text(t.Description, fallback.Description)),
	}
}
