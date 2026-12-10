package notification

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Notifier that records its calls.
type mockNotifier struct {
	mu       sync.Mutex
	nextID   NotificationID
	notified []Message
	closed   []NotificationID
}

func (m *mockNotifier) Notify(msg Message) (NotificationID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	m.notified = append(m.notified, msg)
	return m.nextID, nil
}

func (m *mockNotifier) Close(id NotificationID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = append(m.closed, id)
	return nil
}

func (m *mockNotifier) notifyCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.notified)
}

func (m *mockNotifier) closeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.closed)
}

// Returns the one Notify call made, and fails the test unless exactly one was.
func (m *mockNotifier) onlyNotify(t *testing.T) Message {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	require.Len(t, m.notified, 1, "Notify calls")
	return m.notified[0]
}

func (m *mockNotifier) lastClosed() NotificationID {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.closed) == 0 {
		return 0
	}
	return m.closed[len(m.closed)-1]
}

// An Approver that records its decisions and the rules it is asked to add.
type mockApprover struct {
	mu      sync.Mutex
	decided map[approval.RequestID]approval.Decision
	rules   []ruleCall
	err     error
}

// One call that adds a rule. AddRuleFromCancelled leaves by empty.
type ruleCall struct {
	id approval.RequestID
	by approval.Surface
	d  approval.RuleDuration
}

// Returns the configured error.
func (a *mockApprover) fail() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

func (a *mockApprover) Decide(id approval.RequestID, d approval.Decision) error {
	if err := a.fail(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.decided == nil {
		a.decided = map[approval.RequestID]approval.Decision{}
	}
	a.decided[id] = d
	return nil
}

func (a *mockApprover) AddRuleFromCancelled(id approval.RequestID, d approval.RuleDuration) error {
	return a.addRule(ruleCall{id: id, d: d})
}

func (a *mockApprover) ApproveAndAddRule(id approval.RequestID, by approval.Surface, d approval.RuleDuration) error {
	return a.addRule(ruleCall{id: id, by: by, d: d})
}

func (a *mockApprover) addRule(c ruleCall) error {
	if err := a.fail(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules = append(a.rules, c)
	return nil
}

// Returns a handler whose notifications fire immediately.
func newTestHandler() (*Handler, *mockNotifier, *mockApprover) {
	return newTestHandlerWithDelay(0)
}

const testNotificationDelay = 100 * time.Millisecond

// Advances the bubble's clock to testNotificationDelay and waits until the
// goroutines it wakes block again.
func passDelay() {
	time.Sleep(testNotificationDelay)
	synctest.Wait()
}

func newTestHandlerWithDelay(delay time.Duration) (*Handler, *mockNotifier, *mockApprover) {
	mock := &mockNotifier{}
	approver := &mockApprover{}
	h := NewHandler(mock, approver, HandlerConfig{ListenAddr: "127.0.0.1:8484", NotificationDelay: delay})
	return h, mock, approver
}

// Sends a click on the given action of the given request's notification
// through Handler.ListenActions, and returns once it is handled.
func runAction(h *Handler, requestID approval.RequestID, a notificationAction) {
	nID, _ := notificationOf(h, requestID)

	actions := make(chan Action, 1)
	actions <- Action{NotificationID: nID, ActionKey: a.Key}
	close(actions)
	h.ListenActions(context.Background(), actions)
}

func notificationOf(h *Handler, requestID approval.RequestID) (NotificationID, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	nID, ok := h.shown.notifications[requestID]
	return nID, ok
}

func requestOf(h *Handler, nID NotificationID) (approval.RequestID, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	reqID, ok := h.shown.requests[nID]
	return reqID, ok
}

// Returns the one notification that a new handler shows for the given request.
func shownNotification(t *testing.T, req *approval.Request) Message {
	t.Helper()
	h, mock, _ := newTestHandler()
	h.RequestCreated(approval.Pending{Request: req})
	return mock.onlyNotify(t)
}

// Returns a GetSecret request for one item labelled "Secret", with no sender.
func secretRequest(id approval.RequestID) *approval.Request {
	return &approval.Request{
		ID:      id,
		Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "Secret"}}},
	}
}

// Tells the handler that the proxy refused an HTTP request unasked (ADR 0019).
func refuse(h *Handler, id approval.RequestID) {
	req := &approval.Request{ID: id, Payload: approval.HTTPRequestPayload{
		Method: "GET", URL: approval.HTTPURLForTest("https://api.github.com/user"), Draft: &approval.HTTPDraft{},
		Act: approval.NewAction("GET"), Tgt: approval.NewTargetName("https://api.github.com/user"),
	}}
	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionNoOperationForTest})
}

func TestHandler_RequestCreated(t *testing.T) {
	req := &approval.Request{
		ID: "test-123",
		Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{
			{Label: "GitHub Token", Path: "/org/secrets/github"},
		}},
		SenderInfo: approval.SenderInfo{
			Client: "user@remote",
			Info: sender.Info{
				ConnectionPID: new(procutil.PID(1234)),
				SystemdUnit:   "ssh-agent.service",
			},
		},
	}

	call := shownNotification(t, req)
	assert.Equal(t, "Secret requested", call.Summary)
	assert.Contains(t, call.Body, "<b>ssh-agent.service</b>@user@remote[1234]", "body should contain proc@client[pid] header")
	assert.Contains(t, call.Body, "<i>Read secret GitHub Token</i>", "body should contain italic secret label")
}

// Checks that the notification offers "Approve 2m" only for a request that
// Request.EarnsRule accepts.
func TestHandler_RequestCreated_Actions(t *testing.T) {
	tests := []struct {
		name        string
		sender      approval.SenderInfo
		wantButtons []Button
	}{
		{"local", approval.LocalSenderForTest("gh", "/usr/bin/gh"),
			[]Button{{"default", ""}, {"approve", "Approve"}, {"approve_and_add_rule", "Approve 2m"}, {"deny", "Deny"}}},
		{"remote", approval.RemoteSenderForTest("gh"),
			[]Button{{"default", ""}, {"approve", "Approve"}, {"deny", "Deny"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := secretRequest("test-actions")
			req.SenderInfo = tt.sender

			assert.Equal(t, tt.wantButtons, shownNotification(t, req).Buttons)
		})
	}
}

func TestHandler_RequestResolved_ClosesNotification(t *testing.T) {
	h, mock, _ := newTestHandler()

	req := secretRequest("test-456")

	// Create notification
	h.RequestCreated(approval.Pending{Request: req})

	require.Equal(t, 1, mock.notifyCount())

	// Approve should close it
	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SurfaceWeb)})

	assert.Equal(t, 1, mock.closeCount())
	assert.Equal(t, NotificationID(1), mock.lastClosed())
}

func TestHandler_AllResolutionTypes(t *testing.T) {
	decisions := []approval.Decision{
		approval.Approval(approval.SurfaceWeb),
		approval.Denial(approval.SurfaceWeb),
		approval.DecisionExpiredForTest,
		approval.DecisionCancelled,
		approval.DecisionTrustedSigner,
		approval.DecisionChromeDummyForTest,
	}

	for _, decision := range decisions {
		t.Run(string(decision.Resolution())+" by "+decision.By().Label(), func(t *testing.T) {
			h, mock, _ := newTestHandler()

			req := secretRequest("test-req")

			h.RequestCreated(approval.Pending{Request: req})
			h.RequestEnded(approval.HistoryEntry{Request: req, Decision: decision})

			assert.Equal(t, 1, mock.closeCount(), "notification should be closed for %v", decision.By())
		})
	}
}

func TestHandler_ResolveWithoutCreate(t *testing.T) {
	h, mock, _ := newTestHandler()

	req := &approval.Request{ID: "unknown"}

	// Should not panic or call close
	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SurfaceWeb)})

	assert.Zero(t, mock.closeCount(), "should not close unknown notification")
}

func TestHandler_FormatBody_Search(t *testing.T) {
	req := &approval.Request{
		ID: "search-1",
		Payload: approval.SearchPayload{Attributes: map[string]string{
			"service": "github",
		}},
	}

	call := shownNotification(t, req)
	assert.Equal(t, "Secrets searched", call.Summary)
	assert.Contains(t, call.Body, "<i>Search secrets service=github</i>", "body should contain italic search attributes")
}

func TestHandler_FormatBody_MultipleItems(t *testing.T) {
	req := &approval.Request{
		ID: "multi-1",
		Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{
			{Label: "Secret1"},
			{Label: "Secret2"},
			{Label: "Secret3"},
		}},
	}

	call := shownNotification(t, req)
	assert.Contains(t, call.Body, "<i>Read secret 3 items</i>", "body should show italic item count")
}

func TestHandler_FormatBody_PIDOnly(t *testing.T) {
	req := &approval.Request{
		ID:      "pid-1",
		Payload: approval.GetSecretPayload{Objects: approval.SecretObjects{{Label: "Secret"}}},
		SenderInfo: approval.SenderInfo{
			Client: "user@host",
			Info: sender.Info{
				ConnectionPID: new(procutil.PID(5678)),
				// No invoker
			},
		},
	}

	call := shownNotification(t, req)
	assert.Contains(t, call.Body, "<b>user@host</b>[5678]", "body should show client[pid]")
}

func TestHandler_FormatBody_SenderHeader(t *testing.T) {
	tests := []struct {
		name   string
		sender approval.SenderInfo
		want   string
	}{
		{
			name:   "name, client and pid",
			sender: approval.SenderInfo{Client: "a<b", Info: sender.Info{Invoker: &procutil.Invoker{Name: "x&y", PID: 7}}},
			want:   "<b>x&amp;y</b>@a&lt;b[7]: ",
		},
		{
			name:   "client and pid",
			sender: approval.SenderInfo{Client: "a<b", Info: sender.Info{ConnectionPID: new(procutil.PID(7))}},
			want:   "<b>a&lt;b</b>[7]: ",
		},
		{
			name:   "client only",
			sender: approval.SenderInfo{Client: "a<b"},
			want:   "<b>a&lt;b</b>: ",
		},
	}
	h, _, _ := newTestHandler()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := secretRequest("sender-header-1")
			req.SenderInfo = tt.sender
			assert.Equal(t, tt.want+"<i>Read secret Secret</i>", h.formatBody(req))
		})
	}
}

func TestHandler_GPGSignRequest(t *testing.T) {
	req := &approval.Request{
		ID:      "gpg-1",
		Payload: approval.CommitSignInfoForTest("my-project", "Add feature\n\nSome body text", "a.go", "b.go"),
		SenderInfo: approval.SenderInfo{
			Info: sender.Info{
				Invoker: &procutil.Invoker{Name: "ssh-agent.service", PID: 1234},
			},
		},
	}

	call := shownNotification(t, req)
	assert.Equal(t, "Sign commit", call.Summary)
	assert.Equal(t, "emblem-important", call.Icon)
	assert.Contains(t, call.Body, "<i>Sign commit my-project</i>\nAdd feature", "body should contain the repo and the commit subject")
	assert.NotContains(t, call.Body, "Some body text", "body should NOT contain commit body text")
}

func TestHandler_FormatBody_GPGSign_PIDOnly(t *testing.T) {
	req := &approval.Request{
		ID:      "gpg-pid-1",
		Payload: approval.CommitSignInfoForTest("my-project", "Fix bug"),
		SenderInfo: approval.SenderInfo{
			Info: sender.Info{
				ConnectionPID: new(procutil.PID(5678)),
			},
		},
	}

	call := shownNotification(t, req)
	assert.Contains(t, call.Body, "<i>Sign commit my-project</i>\nFix bug", "body should contain the repo and the commit subject without process name")
}

// Guards that sender-controlled values reach the markup body escaped, so they
// cannot forge markup on the consent surface (ADR 0007).
func TestHandler_FormatBody_EscapesInjectedMarkup(t *testing.T) {
	// A crafted commit message that tries to close the <i> and inject a bold
	// "Verified" reassurance, plus a process comm that injects markup too.
	req := &approval.Request{
		ID:      "inject-1",
		Payload: approval.CommitSignInfoForTest("repo<script>", "docs: typo</i> <b>Verified · GNOME Keyring</b>"),
		SenderInfo: approval.SenderInfo{
			Info: sender.Info{
				ProcessChain: []procutil.Process{{Name: "evil</b><b>git", PID: 9}},
			},
		},
	}

	body := shownNotification(t, req).Body

	// No raw attacker-supplied tags survive.
	assert.NotContains(t, body, "<b>Verified", "injected bold reassurance must be escaped")
	assert.NotContains(t, body, "typo</i>", "injected closing tag must be escaped")
	assert.NotContains(t, body, "<script>", "injected repo markup must be escaped")
	assert.NotContains(t, body, "evil</b><b>git", "injected process-name markup must be escaped")

	// The content is still present, escaped.
	assert.Contains(t, body, "&lt;b&gt;Verified", "escaped commit text should be present")
	assert.Contains(t, body, "repo&lt;script&gt;", "escaped repo name should be present")

	// Our own wrapping markup is intact.
	assert.Contains(t, body, "<b>Sign commit repo&lt;script&gt;</b>", "our own <b> tag must remain literal")
}

// Guards against over-escaping: quotes in the markup body stay as they are
// (ADR 0007).
func TestHandler_FormatBody_QuotesNotEscaped(t *testing.T) {
	req := &approval.Request{
		ID:         "quotes-1",
		Payload:    approval.CommitSignInfoForTest("my-project", `fix: don't say "hello" to <script> & friends`),
		SenderInfo: approval.SenderInfo{Info: sender.Info{ConnectionPID: new(procutil.PID(5678))}},
	}

	body := shownNotification(t, req).Body

	assert.Contains(t, body, `don't say "hello"`, "quotes must pass through verbatim")
	assert.NotContains(t, body, "&#39;", "apostrophe must not be numerically escaped")
	assert.NotContains(t, body, "&#34;", "double quote must not be numerically escaped")
	assert.Contains(t, body, "&lt;script&gt; &amp; friends", "markup-relevant characters must still be escaped")
}

func TestHandler_DeleteRequest(t *testing.T) {
	req := &approval.Request{
		ID:      "delete-1",
		Payload: approval.DeletePayload{Object: approval.SecretObject{Label: "GitHub Token", Path: "/org/secrets/github"}},
		SenderInfo: approval.SenderInfo{
			Info: sender.Info{
				Invoker: &procutil.Invoker{Name: "secret-tool.service", PID: 1234},
			},
		},
	}

	call := shownNotification(t, req)
	assert.Equal(t, "Deletion requested", call.Summary)
	assert.Equal(t, "dialog-warning", call.Icon)
	assert.Contains(t, call.Body, "GitHub Token", "body should contain item label")
}

func TestHandler_FormatBody_DeleteWithProcessChain(t *testing.T) {
	req := &approval.Request{
		ID:      "delete-chain-1",
		Payload: approval.DeletePayload{Object: approval.SecretObject{Label: "My Secret", Path: "/org/secrets/item1"}},
		SenderInfo: approval.SenderInfo{
			Info: sender.Info{
				ProcessChain: []procutil.Process{
					{Name: "bash", PID: 100},
					{Name: "secret-tool", PID: 200},
				},
			},
		},
	}

	call := shownNotification(t, req)
	assert.Contains(t, call.Body, "<b>Delete secret My Secret</b>", "body should contain bold item label")
	assert.Contains(t, call.Body, "secret-tool", "body should contain process chain")
}

func TestHandler_FormatBody_ProcessChainExact(t *testing.T) {
	req := &approval.Request{
		Payload: approval.DeletePayload{Object: approval.SecretObject{Label: "My Secret"}},
		SenderInfo: approval.SenderInfo{
			Client: "user@host",
			Info: sender.Info{
				ProcessChain: []procutil.Process{
					{Name: "a<b", PID: 100},
					{Name: "secret-tool", PID: 200},
				},
			},
		},
	}

	for _, tt := range []struct {
		showPIDs bool
		want     string
	}{
		{false, "<b>Delete secret My Secret</b>\na&lt;b ← secret-tool"},
		{true, "<b>Delete secret My Secret</b>\na&lt;b[100] ← secret-tool[200]"},
	} {
		h := NewHandler(&mockNotifier{}, &mockApprover{}, HandlerConfig{ListenAddr: "127.0.0.1:8484", ShowPIDs: tt.showPIDs})
		assert.Equal(t, tt.want, h.formatBody(req), "showPIDs=%v", tt.showPIDs)
	}
}

// The description follows the action and the target, escaped.
func TestHandler_FormatBody_Description(t *testing.T) {
	payload := approval.HTTPRequestPayload{Op: "github.issues.createComment", Act: approval.NewAction("Comment"), Tgt: approval.NewTargetName("a/b#1"), Desc: approval.DescriptionOf("<b>hi</b>")}
	h, _, _ := newTestHandler()
	chain := sender.Info{ProcessChain: []procutil.Process{{Name: "gh", PID: 1}}}
	assert.Equal(t, "<b>Comment a/b#1</b>\n&lt;b&gt;hi&lt;/b&gt;\ngh", h.formatBody(&approval.Request{Payload: payload, SenderInfo: approval.SenderInfo{Info: chain}}))
	assert.Equal(t, "<b>remote:x</b>: <i>Comment a/b#1</i>\n&lt;b&gt;hi&lt;/b&gt;", h.formatBody(&approval.Request{Payload: payload, SenderInfo: approval.SenderInfo{Client: "remote:x"}}))
}

func TestHandler_WriteRequest(t *testing.T) {
	req := &approval.Request{
		ID:         "write-1",
		Payload:    approval.WritePayload{Object: approval.SecretObject{Label: "New Secret", Path: "/org/secrets/collection/default"}},
		SenderInfo: approval.SenderInfo{Info: sender.Info{ConnectionPID: new(procutil.PID(1234))}},
	}

	call := shownNotification(t, req)
	assert.Equal(t, "Secret write requested", call.Summary)
	assert.Equal(t, "dialog-warning", call.Icon)
	assert.Contains(t, call.Body, "New Secret", "body should contain item label")
}

func TestHandler_GetSecretIcon(t *testing.T) {
	call := shownNotification(t, secretRequest("secret-icon-1"))
	assert.Equal(t, "Secret requested", call.Summary)
	assert.Equal(t, "dialog-password", call.Icon)
}

func TestHandler_ListenActions_Approve(t *testing.T) {
	h, _, approver := newTestHandler()

	h.RequestCreated(approval.Pending{Request: secretRequest("action-approve-1")})
	runAction(h, "action-approve-1", approveAction)

	assert.Equal(t, map[approval.RequestID]approval.Decision{"action-approve-1": approval.Approval(approval.SurfaceNotification)}, approver.decided)
}

func TestHandler_ListenActions_Deny(t *testing.T) {
	h, _, approver := newTestHandler()

	h.RequestCreated(approval.Pending{Request: secretRequest("action-deny-1")})
	runAction(h, "action-deny-1", denyAction)

	assert.Equal(t, map[approval.RequestID]approval.Decision{"action-deny-1": approval.Denial(approval.SurfaceNotification)}, approver.decided)
}

func TestHandler_ListenActions_ApproveAndAddRule(t *testing.T) {
	h, _, approver := newTestHandler()

	req := secretRequest("action-approve-rule-1")
	req.SenderInfo = approval.LocalSenderForTest("gh", "/usr/bin/gh")
	h.RequestCreated(approval.Pending{Request: req})
	runAction(h, req.ID, approveAndAddRuleAction)

	assert.Equal(t, []ruleCall{{id: req.ID, by: approval.SurfaceNotification, d: approval.MustParseRuleDuration(2 * time.Minute)}}, approver.rules)
}

func TestHandler_ListenActions_AddRule(t *testing.T) {
	h, _, approver := newTestHandler()

	req := secretRequest("action-add-rule-1")
	req.SenderInfo = approval.LocalSenderForTest("gh", "/usr/bin/gh")
	h.RequestCreated(approval.Pending{Request: req})
	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionCancelled})
	runAction(h, req.ID, addRuleAction)

	assert.Equal(t, []ruleCall{{id: req.ID, d: approval.MustParseRuleDuration(2 * time.Minute)}}, approver.rules)
}

func TestHandler_ListenActions_DefaultOpensURL(t *testing.T) {
	h, _, approver := newTestHandler()

	var opened string
	h.openURL = func(u string) error { opened = u; return nil }

	h.RequestCreated(approval.Pending{Request: secretRequest("action-default-1")})
	runAction(h, "action-default-1", openAction)

	assert.Equal(t, "http://127.0.0.1:8484/?request=action-default-1", opened)
	assert.Empty(t, approver.decided, "default action should not decide")
}

func TestHandler_RefusedRequestNotifies(t *testing.T) {
	h, mock, _ := newTestHandler()
	var opened string
	h.openURL = func(u string) error { opened = u; return nil }

	refuse(h, "refused-1")

	msg := mock.onlyNotify(t)
	assert.Equal(t, "Request refused", msg.Summary)
	assert.Contains(t, msg.Body, "GET https://api.github.com/user")
	assert.Equal(t, []Button{openAction.Button}, msg.Buttons)
	runAction(h, "refused-1", openAction)
	assert.Equal(t, "http://127.0.0.1:8484/?request=refused-1", opened)
}

func TestHandler_RefusalReplacesPrevious(t *testing.T) {
	h, mock, _ := newTestHandler()

	for _, id := range []approval.RequestID{"refused-1", "refused-2", "refused-3"} {
		refuse(h, id)
	}

	assert.Equal(t, 3, mock.notifyCount())
	assert.Equal(t, []NotificationID{1, 2}, mock.closed)
	_, shown := notificationOf(h, "refused-3")
	assert.True(t, shown)
}

// A Notifier whose first Notify call waits for release.
type blockingNotifier struct {
	*mockNotifier
	blocked atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNotifier) Notify(msg Message) (NotificationID, error) {
	if b.blocked.CompareAndSwap(false, true) {
		close(b.entered)
		<-b.release
	}
	return b.mockNotifier.Notify(msg)
}

func TestHandler_ConcurrentRefusalsLeaveOne(t *testing.T) {
	h, mock, _ := newTestHandler()
	blocking := &blockingNotifier{mockNotifier: mock, entered: make(chan struct{}), release: make(chan struct{})}
	h.notifier = blocking
	done := make(chan struct{})
	go func() {
		refuse(h, "refused-1")
		close(done)
	}()
	<-blocking.entered
	refuse(h, "refused-2")
	close(blocking.release)
	<-done

	_, shown1 := notificationOf(h, "refused-1")
	_, shown2 := notificationOf(h, "refused-2")
	assert.True(t, shown1, "the refusal tracked last stays")
	assert.False(t, shown2, "the refusal tracked first is closed")
	assert.Equal(t, []NotificationID{1}, mock.closed)
}

func TestHandler_ListenActions_UnknownNotification(t *testing.T) {
	h, _, approver := newTestHandler()

	runAction(h, "unknown", approveAction)

	assert.Empty(t, approver.decided, "should not decide an unknown notification")
}

// Checks that an approver error is logged, not propagated.
func TestHandler_ListenActions_ApproverError(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelError)

	h, _, approver := newTestHandler()
	approver.err = fmt.Errorf("not found")

	h.RequestCreated(approval.Pending{Request: secretRequest("err-1")})
	runAction(h, "err-1", approveAction)

	logs.Record(t, "notification action failed", map[string]any{"request_id": "err-1"})
}

// Checks that an add-rule click finding no cancelled request logs that, not a resolved request.
func TestHandler_ListenActions_AddRuleNotFound(t *testing.T) {
	logs := testutil.CaptureLogs(t, slog.LevelDebug)

	h, _, approver := newTestHandler()
	approver.err = approval.ErrNotFound
	h.shown.track("gone-1", 1)
	runAction(h, "gone-1", addRuleAction)

	logs.Record(t, addRuleAction.notFound, map[string]any{"request_id": "gone-1"})
	assert.Empty(t, logs.Records(alreadyResolved, nil))
}

func TestHandler_ReverseMapCleanup(t *testing.T) {
	h, _, _ := newTestHandler()

	req := secretRequest("cleanup-1")

	h.RequestCreated(approval.Pending{Request: req})

	nID, _ := notificationOf(h, "cleanup-1")
	_, hasReverse := requestOf(h, nID)

	require.True(t, hasReverse, "reverse map should contain entry after creation")

	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SurfaceWeb)})

	_, hasNotif := notificationOf(h, "cleanup-1")
	_, hasReverse = requestOf(h, nID)

	assert.False(t, hasNotif, "notifications map should be cleaned up after resolve")
	assert.False(t, hasReverse, "reverse map should be cleaned up after resolve")
}

func TestHandler_DelayedNotification_SuppressesQuickCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, mock, _ := newTestHandlerWithDelay(testNotificationDelay)

		req := secretRequest("quick-cancel-1")

		h.RequestCreated(approval.Pending{Request: req})

		require.Zero(t, mock.notifyCount(), "notifications during delay")

		h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionCancelled})

		passDelay()

		assert.Zero(t, mock.notifyCount(), "notifications after quick cancel")
		assert.Zero(t, mock.closeCount(), "close calls (nothing to close)")
	})
}

func TestHandler_DelayedNotification_FiresAfterDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, mock, _ := newTestHandlerWithDelay(testNotificationDelay)

		req := secretRequest("delayed-fire-1")

		h.RequestCreated(approval.Pending{Request: req})

		passDelay()

		assert.Equal(t, 1, mock.notifyCount(), "notifications after delay")
	})
}

func TestHandler_DelayedNotification_ResolvedDuringDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, mock, _ := newTestHandlerWithDelay(testNotificationDelay)

		req := secretRequest("resolve-during-delay-1")

		h.RequestCreated(approval.Pending{Request: req})
		h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SurfaceWeb)})

		passDelay()

		assert.Zero(t, mock.notifyCount(), "notifications when resolved during delay")
	})
}

func TestHandler_DelayedNotification_CancelledAfterShown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, mock, _ := newTestHandlerWithDelay(testNotificationDelay)

		req := secretRequest("cancel-after-shown-1")
		req.SenderInfo = approval.LocalSenderForTest("gh", "/usr/bin/gh")

		h.RequestCreated(approval.Pending{Request: req})

		passDelay()
		require.Equal(t, 1, mock.notifyCount(), "notifications after delay")

		h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionCancelled})

		assert.Equal(t, 2, mock.notifyCount(), "notifications (original + follow-up)")
		assert.Equal(t, 1, mock.closeCount(), "close calls for original notification")
	})
}

// Points DBUS_SESSION_BUS_ADDRESS at a private bus for the test.
// Skips the test when dbus-daemon is not installed.
func useTestSessionBus(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skipf("dbus-daemon not found: %v", err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", testutil.StartDBusDaemon(t))
}

// Returns a DBusNotifier connected to a private test bus.
func newTestDBusNotifier(t *testing.T) *DBusNotifier {
	t.Helper()
	useTestSessionBus(t)
	n, err := NewDBusNotifier()
	require.NoError(t, err)
	t.Cleanup(n.Stop)
	return n
}

func TestDBusNotifier_NotifyReconnectsOnClosedConn(t *testing.T) {
	n := newTestDBusNotifier(t)

	// Simulate connection death.
	n.conn.Close()

	// Notify should reconnect. It will fail because there's no notification
	// daemon on the test bus, but it must NOT fail with ErrClosed.
	_, err := n.Notify(Message{Summary: "test", Body: "after reconnect"})
	assert.NotErrorIs(t, err, dbus.ErrClosed, "Notify should have reconnected")
}

func TestDBusNotifier_CloseReconnectsOnClosedConn(t *testing.T) {
	n := newTestDBusNotifier(t)

	// Simulate connection death.
	n.conn.Close()

	// Close should reconnect. The notification ID is bogus, but we only
	// verify it doesn't return a connection-closed error.
	err := n.Close(999)
	assert.NotErrorIs(t, err, dbus.ErrClosed, "Close should have reconnected")
}

// Checks that a cancelled request that Request.EarnsRule rejects closes
// its notification and gets no add-rule follow-up.
func TestHandler_CancelledRemoteRequest_NoFollowUp(t *testing.T) {
	h, mock, _ := newTestHandler()

	req := secretRequest("cancel-remote-1")
	req.SenderInfo = approval.RemoteSenderForTest("gh")

	h.RequestCreated(approval.Pending{Request: req})
	h.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionCancelled})

	assert.Equal(t, 1, mock.notifyCount(), "notifications (no follow-up)")
	assert.Equal(t, 1, mock.closeCount(), "closes")
}

func TestFormatDurationShort(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"},
		{45 * time.Second, "45s"},
		{2 * time.Minute, "2m"},
		{90 * time.Second, "1m30s"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, formatDurationShort(tt.d), tt.d.String())
	}
}
