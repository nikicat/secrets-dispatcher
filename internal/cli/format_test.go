package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

func render(t *testing.T, format func(TextFormatter) error) string {
	t.Helper()
	var buf strings.Builder
	require.NoError(t, format(TextFormatter{W: &buf}))
	return buf.String()
}

// Returns the requester that the given client makes of a process with the
// given invoker name, PID and UID.
func requesterForTest(client approval.ClientName, name procutil.ProcessName, pid procutil.PID, uid procutil.UID) approval.Requester {
	return approval.SenderInfo{Client: client, Invoker: &procutil.Invoker{Name: name, PID: pid}, UID: &uid}.Requester()
}

// Pins the column layout of the pending and history tables.
func TestFormatTables_Layout(t *testing.T) {
	req := RequestRecord{
		ID:        "0123456789abcdef",
		Type:      approval.RequestTypeGetSecret,
		Requester: requesterForTest(approval.ClientLocal, "a-process-name-longer-than-twenty", 4242, 1000),
		Target:    approval.NewTargetName("a label that is longer than the WHAT column"),
	}
	pending := render(t, func(f TextFormatter) error {
		return f.FormatPending([]PendingEntry{pendingEntry(req, time.Now().Add(-time.Minute))})
	})
	assert.Equal(t, ""+
		"ID        REQUESTER                 PID    UID  TYPE          WHAT                       EXPIRES\n"+
		"--------  --------------------  -------  -----  ------------  -------------------------  -------\n"+
		"0123456…  a-process-name-long…     4242   1000  get_secret    a label that is longer t…  expired\n",
		pending)

	history := render(t, func(f TextFormatter) error {
		return f.FormatHistory([]HistoryEntry{historyEntry(RequestRecord{ID: "abc", Type: approval.RequestTypeGetSecret}, approval.RuleDecisionForTest("gh-reads", approval.RuleApprove), time.Now().Add(time.Hour))})
	})
	assert.Equal(t, ""+
		"ID        REQUESTER                 PID    UID  TYPE          RESULT      BY                WHAT                  RESOLVED\n"+
		"--------  --------------------  -------  -----  ------------  ----------  ----------------  --------------------  --------\n"+
		"abc       -                           -      -  get_secret    approved    rule gh-reads     -                     just now\n",
		history)

	cyrillic := RequestRecord{
		ID:        "abc",
		Type:      approval.RequestTypeGetSecret,
		Requester: requesterForTest("клиент-с-длинным-именем", "", 4242, 1000),
		Target:    approval.NewTargetName("пароль от почты на работе и дома"),
	}
	cut := render(t, func(f TextFormatter) error {
		return f.FormatPending([]PendingEntry{pendingEntry(cyrillic, time.Now().Add(-time.Minute))})
	})
	assert.Equal(t, ""+
		"ID        REQUESTER                 PID    UID  TYPE          WHAT                       EXPIRES\n"+
		"--------  --------------------  -------  -----  ------------  -------------------------  -------\n"+
		"abc       клиент-с-длинным-им…     4242   1000  get_secret    пароль от почты на работ…  expired\n",
		cut)
}

// Pins the sessions table and the line each table prints when it has no rows.
func TestFormatTables_SessionsAndEmpty(t *testing.T) {
	now := time.Now().Add(time.Hour)
	sessions := render(t, func(f TextFormatter) error {
		return f.FormatSessions([]websession.Session{{Name: "phone", Created: now, LastSeen: now}})
	})
	assert.Equal(t, ""+
		"NAME                  CREATED               LAST USED\n"+
		"--------------------  --------------------  ---------\n"+
		"phone                 just now              just now\n",
		sessions)

	assert.Equal(t, "No pending requests\n", render(t, func(f TextFormatter) error { return f.FormatPending(nil) }))
	assert.Equal(t, "No history entries\n", render(t, func(f TextFormatter) error { return f.FormatHistory(nil) }))
	assert.Equal(t, "No browser sessions\n", render(t, func(f TextFormatter) error { return f.FormatSessions(nil) }))
}

// Pins the text layout of a pending request. Every value sits in one column,
// whatever its label, and the description and the data are indented under
// their own labels.
func TestFormatEntry_PendingLayout(t *testing.T) {
	entry := pendingEntry(
		RequestRecord{
			ID: "abc", Type: approval.RequestTypeGetSecret,
			CreatedAt: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC),
			Requester: approval.SenderInfo{
				Client: approval.ClientLocal,
				Sender: new(sender.UniqueName(":1.42")), ConnectionPID: new(procutil.PID(1234)), SystemdUnit: "myapp.service",
			}.Requester(),
			Action: approval.NewAction("Read secret"), Target: approval.NewTargetName("pw"), Description: approval.DescriptionOf("Collection: login\nAttributes: user=alice"),
			Data:    json.RawMessage(`{"objects":[{"path":"/org/freedesktop/secrets/collection/login/1","label":"pw"}]}`),
			Choices: []approval.Choice{approval.ApproveChoice(), approval.DenyChoice()},
		},
		time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC),
	)
	out := render(t, func(f TextFormatter) error { return f.FormatEntry(entry) })
	before, _, ok := strings.Cut(out, "Expires:")
	require.True(t, ok, out)
	assert.Equal(t, ""+
		"ID:        abc\n"+
		"Type:      get_secret\n"+
		"Requester: myapp.service\n"+
		"PID:       1234\n"+
		"Sender:    :1.42\n"+
		"Created:   2026-11-22T10:00:00Z\n"+
		"Action:    Read secret\n"+
		"Target:    pw\n"+
		"Description:\n"+
		"  Collection: login\n"+
		"  Attributes: user=alice\n"+
		"Data:\n"+
		"  objects:\n"+
		"    - label: pw\n"+
		"      path: /org/freedesktop/secrets/collection/login/1\n"+
		"Choices:   approve, deny\n",
		before)
}

// Names the variant of a requester that is not a process on the session bus.
func TestFormatEntry_RequesterVariants(t *testing.T) {
	for _, tc := range []struct {
		client approval.ClientName
		want   string
	}{
		{approval.ClientLocal, "Requester: ssh\n"},
		{approval.ClientSSHAgent, "Requester: ssh (through the SSH agent)\n"},
		{"remote:laptop", "Requester: remote:laptop (remote host)\n"},
	} {
		t.Run(string(tc.client), func(t *testing.T) {
			entry := historyEntry(RequestRecord{ID: "abc", Requester: requesterForTest(tc.client, "ssh", 0, 1000)}, approval.Approval(approval.SessionName("phone")), time.Time{})
			out := render(t, func(f TextFormatter) error { return f.FormatEntry(entry) })
			assert.Contains(t, out, tc.want)
		})
	}
}

// A request of a kind that a newer daemon sends shows its requester's name, its
// action and target, its choices and its data (ADR 0016).
func TestFormatEntry_UnknownKinds(t *testing.T) {
	var entry PendingEntry
	require.NoError(t, json.Unmarshal([]byte(`{"id":"abc","type":"http","action":"GET","target":"api.github.com",
		"requester":{"type":"robot","name":"r2","connection_pid":7},"description":"","data":{"host":"api.github.com"},
		"choices":[{"id":"approve"},{"id":"add_rule","rule":{"action":"approve","client":["local"],"operation":["curl.get"]}},{"id":"maybe"}],
		"expires_at":"2999-01-01T00:00:00Z"}`), &entry))
	out := render(t, func(f TextFormatter) error { return f.FormatEntry(entry) })
	assert.Contains(t, out, "Type:      http\n")
	assert.Contains(t, out, "Requester: r2\n")
	assert.Contains(t, out, "Action:    GET\nTarget:    api.github.com\n")
	assert.Contains(t, out, "Choices:   approve, add_rule, maybe\n")
	assert.Contains(t, out, "Data:\n  host: api.github.com\n")
}

// Integers in a request's data print as themselves, not in e-notation.
func TestDataYAML_Integers(t *testing.T) {
	assert.Equal(t, "pid: 1234567\n", dataYAML(json.RawMessage(`{"pid":1234567}`)))
}
