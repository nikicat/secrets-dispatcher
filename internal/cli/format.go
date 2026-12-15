package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// Writes the CLI's output: JSONFormatter for scripts, TextFormatter for people.
type Formatter interface {
	FormatPending(entries []PendingEntry) error
	FormatEntry(e Entry) error
	FormatHistory(entries []HistoryEntry) error
	// Writes the resolution that the given verdict gave the request with the
	// given ID.
	FormatVerdict(v Verdict, id approval.RequestID) error
	FormatSessions(sessions []websession.Session) error
}

// Writes each value as one line of JSON.
type JSONFormatter struct{ W io.Writer }

func (f JSONFormatter) encode(v any) error { return json.NewEncoder(f.W).Encode(v) }

func (f JSONFormatter) FormatPending(entries []PendingEntry) error  { return f.encode(entries) }
func (f JSONFormatter) FormatEntry(e Entry) error                   { return f.encode(e) }
func (f JSONFormatter) FormatHistory(entries []HistoryEntry) error  { return f.encode(entries) }
func (f JSONFormatter) FormatSessions(s []websession.Session) error { return f.encode(s) }

func (f JSONFormatter) FormatVerdict(v Verdict, id approval.RequestID) error {
	return f.encode(struct {
		Status approval.Resolution `json:"status"`
		ID     approval.RequestID  `json:"id"`
	}{v.resolution(), id})
}

// Writes lists as tables and single entries as labelled fields.
type TextFormatter struct{ W io.Writer }

func (f TextFormatter) FormatPending(entries []PendingEntry) error {
	if len(entries) == 0 {
		fmt.Fprintln(f.W, "No pending requests")
		return nil
	}

	t := requestTable(
		[]column[PendingEntry]{{title: "WHAT", width: 25, value: func(e PendingEntry) string { return e.Record().Action.On(e.Record().Target) }}},
		lastColumn[PendingEntry]{title: "EXPIRES", value: func(e PendingEntry) string { return timeLeftUntil(e.ExpiresAt).String() }},
	)
	t.writeHeader(f.W)
	for _, entry := range entries {
		t.writeRow(f.W, entry)
	}
	return nil
}

// A column of a text table.
type column[R any] struct {
	title string
	width int
	// True if the cells are aligned right. False otherwise.
	right bool
	value func(R) string
}

// Returns the given text cut and padded to the column's width.
func (c column[R]) fit(text string) string {
	text = truncate(text, c.width)
	if c.right {
		return fmt.Sprintf("%*s", c.width, text)
	}
	return fmt.Sprintf("%-*s", c.width, text)
}

// The last column of a text table. Its cells are neither cut nor padded.
type lastColumn[R any] struct {
	title string
	value func(R) string
}

// A text table of columns two spaces apart.
type table[R any] struct {
	columns []column[R]
	last    lastColumn[R]
}

// Writes the column titles and a rule under each.
func (t table[R]) writeHeader(w io.Writer) {
	var titles, rules []string
	for _, c := range t.columns {
		titles = append(titles, c.fit(c.title))
		rules = append(rules, strings.Repeat("-", c.width))
	}
	writeLine(w, append(titles, t.last.title))
	writeLine(w, append(rules, strings.Repeat("-", len(t.last.title))))
}

// Writes the row's cells.
func (t table[R]) writeRow(w io.Writer, row R) {
	var cells []string
	for _, c := range t.columns {
		cells = append(cells, c.fit(cellText(c.value(row))))
	}
	writeLine(w, append(cells, cellText(t.last.value(row))))
}

func writeLine(w io.Writer, cells []string) {
	fmt.Fprintln(w, strings.Join(cells, "  "))
}

// Returns the text of a table cell. A value that is not known shows as "-".
func cellText(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// Returns the table of the request columns, then the given columns, then the
// given last column.
func requestTable[R Entry](columns []column[R], last lastColumn[R]) table[R] {
	return table[R]{columns: append(requestColumns[R](), columns...), last: last}
}

// The columns that every request table starts with.
func requestColumns[R Entry]() []column[R] {
	return []column[R]{
		{title: "ID", width: 8, value: func(e R) string { return string(e.Record().ID) }},
		{title: "REQUESTER", width: 20, value: func(e R) string { return e.Record().Requester.Name() }},
		{title: "PID", width: 7, right: true, value: func(e R) string {
			if pid, ok := e.Record().Requester.Info().DisplayPID(); ok {
				return pid.String()
			}
			return ""
		}},
		{title: "UID", width: 5, right: true, value: func(e R) string {
			if uid := e.Record().Requester.Info().UID; uid != nil {
				return uid.String()
			}
			return ""
		}},
		{title: "TYPE", width: 12, value: func(e R) string { return string(e.Record().Type) }},
	}
}

func truncate(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen-1]) + "…"
}

// The time left until a pending request expires, to the second.
type timeLeft time.Duration

func timeLeftUntil(expiresAt time.Time) timeLeft {
	return timeLeft(time.Until(expiresAt).Round(time.Second))
}

func (l timeLeft) expired() bool { return l <= 0 }

// Returns the time left, or "expired".
func (l timeLeft) String() string {
	if l.expired() {
		return "expired"
	}
	return time.Duration(l).String()
}

func (f TextFormatter) FormatEntry(e Entry) error {
	_, err := fmt.Fprint(f.W, e)
	return err
}

func (e PendingEntry) String() string {
	var d details
	d.request(&e.Pending.Record)
	d.choices(e.Pending.Choices)
	d.expiry(e.ExpiresAt)
	return d.String()
}

func (e HistoryEntry) String() string {
	var d details
	d.request(&e.Request)
	d.field("Result", string(e.Resolution))
	d.field("By", e.By.Label())
	d.field("Resolved", fmt.Sprintf("%s (%s)", e.ResolvedAt.Format(time.RFC3339), formatAgo(e.ResolvedAt)))
	return d.String()
}

// A request written as text, one labeled field per line.
type details struct{ strings.Builder }

// The width of a field's label and its colon, which fits the longest label.
const labelWidth = len("Requester:")

// Writes a line of the given label and value, with every value in one column.
func (d *details) field(label, value string) {
	fmt.Fprintf(d, "%-*s %s\n", labelWidth, label+":", value)
}

// Writes the request, with data as text so an unknown type shows in full (ADR 0016).
func (d *details) request(req *RequestRecord) {
	d.field("ID", string(req.ID))
	d.field("Type", string(req.Type))
	d.requester(req.Requester)
	d.field("Created", req.CreatedAt.Format(time.RFC3339))
	d.field("Action", req.Action.String())
	d.field("Target", req.Target.String())
	d.block("Description", req.Description.String())
	d.block("Data", dataYAML(req.Data))
}

// Writes the label on its own line and the text's lines indented under it, or
// nothing when the text is empty.
func (d *details) block(label, text string) {
	if text == "" {
		return
	}
	fmt.Fprintf(d, "%s:\n", label)
	for line := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		fmt.Fprintf(d, "  %s\n", line)
	}
}

// Returns the request's data as YAML, or "" when it has none.
func dataYAML(data json.RawMessage) string {
	var v any
	if yaml.Unmarshal(data, &v) != nil || v == nil {
		return ""
	}
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if enc.Encode(v) != nil {
		return ""
	}
	return b.String()
}

// What `show` adds after a requester's name, by the kind of requester.
var requesterNotes = map[approval.RequesterKind]string{
	approval.RequesterSSHAgent: " (through the SSH agent)",
	approval.RequesterRemote:   " (remote host)",
}

// Writes who asks: the requester's name and kind, then what its sender is.
func (d *details) requester(r approval.Requester) {
	d.field("Requester", r.Name()+requesterNotes[r.Kind()])
	d.sender(r.Info())
}

// Writes the sender's PID, bus name and process chain.
func (d *details) sender(info sender.Info) {
	if pid, ok := info.DisplayPID(); ok {
		d.field("PID", pid.String())
	}
	if s := info.Sender; s != nil {
		d.field("Sender", string(*s))
	}
	if len(info.ProcessChain) == 0 {
		return
	}
	fmt.Fprintln(d, "Chain:")
	for _, p := range info.ProcessChain {
		exe := string(p.Name)
		if path, ok := p.ExePath(); ok {
			exe = string(path)
		}
		fmt.Fprintf(d, "  %s[%d]", exe, p.PID)
		if cwd, ok := p.CWDPath(); ok {
			fmt.Fprintf(d, " cwd=%s", cwd)
		}
		fmt.Fprintln(d)
		if len(p.Args) > 1 {
			fmt.Fprintf(d, "    args: %s\n", strings.Join(p.Args[1:], " "))
		}
	}
}

// Writes the answers that the request offers.
func (d *details) choices(choices []approval.Choice) {
	ids := make([]string, len(choices))
	for i, c := range choices {
		ids[i] = string(c.ID())
	}
	d.field("Choices", strings.Join(ids, ", "))
}

func (d *details) expiry(expiresAt time.Time) {
	left := timeLeftUntil(expiresAt)
	status := left.String()
	if !left.expired() {
		status += " remaining"
	}
	d.field("Expires", fmt.Sprintf("%s (%s)", expiresAt.Format(time.RFC3339), status))
}

func (f TextFormatter) FormatHistory(entries []HistoryEntry) error {
	if len(entries) == 0 {
		fmt.Fprintln(f.W, "No history entries")
		return nil
	}

	t := requestTable(
		[]column[HistoryEntry]{
			{title: "RESULT", width: 10, value: func(e HistoryEntry) string { return string(e.Resolution) }},
			{title: "BY", width: 16, value: func(e HistoryEntry) string { return e.By.Label() }},
			{title: "WHAT", width: 20, value: func(e HistoryEntry) string { return e.Request.Action.On(e.Request.Target) }},
		},
		lastColumn[HistoryEntry]{title: "RESOLVED", value: func(e HistoryEntry) string { return formatAgo(e.ResolvedAt) }},
	)
	t.writeHeader(f.W)
	for _, entry := range entries {
		t.writeRow(f.W, entry)
	}
	return nil
}

func (f TextFormatter) FormatSessions(sessions []websession.Session) error {
	if len(sessions) == 0 {
		fmt.Fprintln(f.W, "No browser sessions")
		return nil
	}
	t := table[websession.Session]{
		columns: []column[websession.Session]{
			{title: "NAME", width: 20, value: func(s websession.Session) string { return string(s.Name) }},
			{title: "CREATED", width: 20, value: func(s websession.Session) string { return formatAgo(s.Created) }},
		},
		last: lastColumn[websession.Session]{title: "LAST USED", value: func(s websession.Session) string { return formatAgo(s.LastSeen) }},
	}
	t.writeHeader(f.W)
	for _, s := range sessions {
		t.writeRow(f.W, s)
	}
	return nil
}

func formatAgo(t time.Time) string {
	ago := time.Since(t).Round(time.Second)
	if ago < 0 {
		return "just now"
	}
	return ago.String() + " ago"
}

func (f TextFormatter) FormatVerdict(v Verdict, id approval.RequestID) error {
	fmt.Fprintf(f.W, "Request %s: %s\n", id, v.resolution())
	return nil
}
