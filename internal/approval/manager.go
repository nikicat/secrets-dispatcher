// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// Reports a request that the user denied, or that ended cancelled.
var ErrDenied = errors.New("access denied by user")

// Reports a request that expired while it waited for approval.
var ErrTimeout = errors.New("approval request timed out")

// Reports an ID that names no pending request or rule.
var ErrNotFound = errors.New("not found")

// Reports a request dropped without asking the user, by an ignore rule or as a
// Chrome dummy secret write.
var ErrIgnored = errors.New("request ignored by a rule")

// Reports a request that a rule with action "deny" denied.
var ErrDeniedByRule = errors.New("access denied by a rule")

// Reports a request that Request.AutoApprovable rejects, so no rule is made
// from it.
var ErrNotAutoApprovable = errors.New("request has no local executable for an auto-approve rule to match")

// Receives the manager's events, each in the goroutine that caused it.
type Observer interface {
	// Reports a request that now waits for the user.
	RequestCreated(Pending)
	// Reports a request that ended, with the entry that History records for it.
	RequestEnded(HistoryEntry)
	// Reports a rule that an approval made, or whose expiry it extended.
	RuleAdded(MadeRule)
	// Reports a rule that an approval made and that was removed before it
	// expired.
	RuleRemoved(MadeRule)
}

// An Observer that ignores every event. An observer embeds it and overrides
// the methods for the events it reads.
type IgnoreEvents struct{}

func (IgnoreEvents) RequestCreated(Pending)    {}
func (IgnoreEvents) RequestEnded(HistoryEntry) {}
func (IgnoreEvents) RuleAdded(MadeRule)        {}
func (IgnoreEvents) RuleRemoved(MadeRule)      {}

// The one approval manager that every approval surface decides through
// (ADR 0007). Each access is a separate request, unless a rule decides it
// (ADR 0004, ADR 0020).
type Manager struct {
	mu      sync.RWMutex
	pending map[RequestID]*pendingRequest
	timeout time.Duration
	// True if every request is approved without asking. False otherwise.
	disabled bool

	observersMu sync.RWMutex
	observers   map[Observer]struct{}

	historyMu  sync.RWMutex
	history    []HistoryEntry
	historyMax int

	claims clientClaims

	rulesMu sync.Mutex
	// The rules that approvals made, oldest first.
	madeRules []MadeRule
	// The burst rules that approvals made, oldest first.
	burstRules          []burstRule
	approvalWindow      time.Duration
	autoApproveDuration time.Duration
	trustedSigners      []TrustedSigner
	ignoreChromeDummy   bool
	configRules         []ConfigRule
}

type ManagerConfig struct {
	// How long a request waits for user approval before it expires.
	Timeout time.Duration
	// The maximum number of ended requests that History keeps.
	HistoryMax int
	// How long the rule that an approval of items makes for the sender's
	// connection lasts (ADR 0004). Zero turns it off.
	ApprovalWindow time.Duration
	// How long a rule that "approve and auto-approve" makes lasts.
	AutoApproveDuration time.Duration
	TrustedSigners      []TrustedSigner
	// True if the manager drops Chrome's dummy secret writes without asking
	// (ADR 0018). False otherwise.
	IgnoreChromeDummy bool
	// The rules from the config, resolved.
	Rules []ConfigRule
}

func NewManager(cfg ManagerConfig) *Manager {
	return &Manager{
		pending:             make(map[RequestID]*pendingRequest),
		timeout:             cfg.Timeout,
		observers:           make(map[Observer]struct{}),
		historyMax:          cfg.HistoryMax,
		approvalWindow:      cfg.ApprovalWindow,
		autoApproveDuration: cfg.AutoApproveDuration,
		trustedSigners:      cfg.TrustedSigners,
		ignoreChromeDummy:   cfg.IgnoreChromeDummy,
		configRules:         cfg.Rules,
	}
}

// Returns a manager that approves every request without asking.
func NewDisabledManager() *Manager {
	return &Manager{
		pending:             make(map[RequestID]*pendingRequest),
		disabled:            true,
		observers:           make(map[Observer]struct{}),
		historyMax:          100,
		autoApproveDuration: DefaultAutoApproveDuration,
	}
}

// Registers the given observer to receive the manager's events.
func (m *Manager) Subscribe(o Observer) {
	m.observersMu.Lock()
	defer m.observersMu.Unlock()
	m.observers[o] = struct{}{}
}

// Stops sending the manager's events to the given observer.
func (m *Manager) Unsubscribe(o Observer) {
	m.observersMu.Lock()
	defer m.observersMu.Unlock()
	delete(m.observers, o)
}

// Delivers an event to every observer in the caller's goroutine.
func (m *Manager) notify(deliver func(Observer)) {
	m.observersMu.RLock()
	defer m.observersMu.RUnlock()
	for o := range m.observers {
		deliver(o)
	}
}

// Logs the entry's end, records it in History, and tells observers that its
// request ended.
func (m *Manager) publishEnd(entry HistoryEntry) {
	logResolved(entry)
	m.recordEnd(entry)
}

// Records the entry in History, and tells observers that its request ended.
func (m *Manager) recordEnd(entry HistoryEntry) {
	m.pushHistory(entry)
	m.notify(func(o Observer) { o.RequestEnded(entry) })
}

// Puts the given entry first in History, and keeps at most historyMax entries
// by dropping the oldest.
func (m *Manager) pushHistory(entry HistoryEntry) {
	m.historyMu.Lock()
	defer m.historyMu.Unlock()
	m.history = append([]HistoryEntry{entry}, m.history...)
	if len(m.history) > m.historyMax {
		m.history = m.history[:m.historyMax]
	}
}

// Returns a copy of the history entries, newest first.
func (m *Manager) History() []HistoryEntry {
	m.historyMu.RLock()
	defer m.historyMu.RUnlock()
	return append([]HistoryEntry{}, m.history...)
}

// Returns the history entry with the given request ID.
func (m *Manager) GetHistoryEntry(requestID RequestID) (HistoryEntry, bool) {
	m.historyMu.RLock()
	defer m.historyMu.RUnlock()
	i := slices.IndexFunc(m.history, func(e HistoryEntry) bool { return e.Request.ID == requestID })
	if i < 0 {
		return HistoryEntry{}, false
	}
	return m.history[i], true
}

// Blocks until the user decides, unless a rule decides first (ADR 0004).
// Returns the request's ID, empty when the manager is disabled, and reports
// whether the user approved at a prompt. Errors with ErrDenied, ErrTimeout,
// ErrDeniedByRule, ErrIgnored or the context's error. History and the
// observers may learn of the end only after it returns.
func (m *Manager) RequireApproval(ctx context.Context, info RequestInfo) (id RequestID, prompted bool, err error) {
	if m.disabled {
		return "", false, nil
	}

	if m.dropsChromeDummyWrite(info) {
		return m.settle(info, decisionChromeDummy), false, ErrIgnored
	}

	if m.burstCovers(info) {
		// Logged, but kept out of History, which a burst would flood (ADR 0004).
		entry := m.newRequest(info).historyEntry(decisionBurst)
		logResolved(entry)
		return entry.Request.ID, false, nil
	}
	if rule, ok := m.CheckRules(info); ok {
		id, err := m.settleByRule(rule, info)
		return id, false, err
	}

	entry := m.Await(ctx, info)
	if entry.Decision.Resolution() == ResolutionCancelled && ctx.Err() != nil {
		return entry.Request.ID, false, ctx.Err()
	}
	return entry.Request.ID, entry.Decision.Resolution().Approves(), entry.Decision.Resolution().err()
}

// Creates a pending request that expires after the manager's timeout
// (ADR 0004), and returns its ID without waiting, unlike Await.
func (m *Manager) Create(info RequestInfo) RequestID {
	return m.addPending(info).ID
}

// Adds the request as pending, waits until it ends, and returns the History
// entry of its end. Ending the context cancels the request. The entry is then
// ResolutionCancelled, unless the request ended another way first.
func (m *Manager) Await(ctx context.Context, info RequestInfo) HistoryEntry {
	p := m.addPending(info)
	select {
	case <-p.done:
	case <-ctx.Done():
		m.Decide(p.ID, DecisionCancelled) //nolint:errcheck // resolved meanwhile is fine
		<-p.done
	}
	return p.outcome
}

// Adds the request as pending, tells observers it was created, and returns it
// without waiting. It expires after the manager's timeout unless it is resolved
// first (ADR 0004).
func (m *Manager) addPending(info RequestInfo) *pendingRequest {
	req := m.newRequest(info)
	p := &pendingRequest{
		Request:   req,
		ExpiresAt: req.CreatedAt.Add(m.timeout),
		done:      make(chan struct{}),
	}

	m.mu.Lock()
	m.pending[req.ID] = p
	m.mu.Unlock()

	m.notify(func(o Observer) { o.RequestCreated(p.Pending) })

	// Armed after the created event, so that observers never see the request
	// expire before they see it created.
	m.mu.Lock()
	if _, ok := m.pending[req.ID]; ok {
		p.expiry = time.AfterFunc(time.Until(p.ExpiresAt), func() {
			m.resolve(req.ID, decisionExpired, nil, nil) //nolint:errcheck // resolved meanwhile is fine
		})
	}
	m.mu.Unlock()
	return p
}

// Returns a new record of the request, which the log records as created.
func (m *Manager) newRequest(info RequestInfo) *Request {
	req := info.newRecord()
	slog.LogAttrs(context.Background(), slog.LevelInfo, "request created", req.logAttrs()...)
	return req
}

// Logs the end of the entry's request.
func logResolved(entry HistoryEntry) {
	slog.LogAttrs(context.Background(), slog.LevelInfo, "request resolved", entry.logAttrs()...)
}

// Ends the pending request with the given id as d decides it, and runs settle
// before its waiter and the observers hear of the end. Errors with ErrNotFound
// when no such request is pending, and with admit's error, which keeps it
// pending.
func (m *Manager) resolve(id RequestID, d Decision, admit func(*Request) error, settle func(*Request)) error {
	return m.end(id, func(req *Request) HistoryEntry { return req.historyEntry(d) }, admit, settle)
}

// Ends the pending request as resolve does, with the History entry that entry
// builds for it.
func (m *Manager) end(id RequestID, entry func(*Request) HistoryEntry, admit func(*Request) error, settle func(*Request)) error {
	m.mu.Lock()
	p, ok := m.pending[id]
	if !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	if admit != nil {
		if err := admit(p.Request); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	delete(m.pending, id)
	if p.expiry != nil {
		p.expiry.Stop()
	}
	p.outcome = entry(p.Request)
	m.mu.Unlock()

	if settle != nil {
		settle(p.Request)
	}
	// Logged before the waiter returns, so that the transport's line comes after.
	logResolved(p.outcome)
	close(p.done)
	m.recordEnd(p.outcome)
	return nil
}

// Returns the requests that wait for the user and have not expired.
func (m *Manager) Pending() []Pending {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	result := make([]Pending, 0, len(m.pending))
	for _, p := range m.pending {
		if !p.expired(now) {
			result = append(result, p.Pending)
		}
	}
	return result
}

// Ends the pending request with the given id as d decides it. An approval also
// makes the rule for the sender's connection (ADR 0004). Errors with
// ErrNotFound when no such request is pending.
func (m *Manager) Decide(id RequestID, d Decision) error {
	var settle func(*Request)
	if d.Resolution() == ResolutionApproved {
		settle = m.addBurstRulesFor
	}
	return m.resolve(id, d, nil, settle)
}

// Approves the request through the given surface as Decide does, errors
// included, and adds the rule that "approve and auto-approve" makes (ADR 0004).
// Errors with ErrNotAutoApprovable, approving nothing, unless
// Request.AutoApprovable holds.
func (m *Manager) ApproveAndAutoApprove(id RequestID, by Surface) error {
	return m.resolve(id, Approval(by), func(req *Request) error {
		_, err := req.AutoApproveRule()
		return err
	}, func(req *Request) {
		m.addBurstRulesFor(req)
		m.AddAutoApproveRule(req) //nolint:errcheck // admit checked it
	})
}

// Ends every pending request as cancelled by the daemon's shutdown.
func (m *Manager) Close() {
	m.mu.RLock()
	ids := slices.Collect(maps.Keys(m.pending))
	m.mu.RUnlock()
	for _, id := range ids {
		m.resolve(id, decisionShutdown, nil, nil) //nolint:errcheck // resolved meanwhile is fine
	}
}

// Returns the number of pending requests.
func (m *Manager) PendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pending)
}

// Returns how long a request waits for the user before it expires.
func (m *Manager) Timeout() time.Duration {
	return m.timeout
}

// Returns the pending request with the given ID.
func (m *Manager) GetPending(id RequestID) (Pending, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.pending[id]
	if !ok {
		return Pending{}, false
	}
	return p.Pending, true
}

// Ends a pending gpg_sign request with the approval d and what the daemon got
// for it. A failed or missing gpg run is approved too, and the thin client then
// fails as GPGResult.ForGit says.
// Errors with ErrNotFound when no request with that id is pending.
func (m *Manager) ApproveGPGSign(id RequestID, res GPGResult, d Decision) error {
	return m.end(id, func(req *Request) HistoryEntry {
		entry := req.historyEntry(d)
		entry.gpgResult = res
		return entry
	}, nil, nil)
}

// Returns the configured trusted signers, never nil.
func (m *Manager) ListTrustedSigners() []TrustedSigner {
	return append([]TrustedSigner{}, m.trustedSigners...)
}

// Checks whether a trusted_signers entry lets a git signing request skip the
// prompt. A request that did not come through the thin client never skips it,
// since its repo name and changed files may be forged (ADR 0008).
func (m *Manager) CheckTrustedSigner(info RequestInfo) bool {
	req, ok := info.GPGSign()
	if !ok || !req.Sender.PeerTrusted {
		return false
	}
	return slices.ContainsFunc(m.trustedSigners, func(ts TrustedSigner) bool {
		return ts.matches(req.Sender.ProcessChain, req.Sign.RepoName, req.Sign.Signed())
	})
}

// Returns the /proc/PID/exe path of the invoker, or false when it is unknown.
func (s SenderInfo) invokerExe() (procutil.Path, bool) {
	if s.Invoker == nil {
		return "", false
	}
	for _, p := range s.ProcessChain {
		if p.PID == s.Invoker.PID {
			return p.ExePath()
		}
	}
	return "", false
}

// The xdg:schema that Chrome uses for its dummy keyring-unlock probes.
const ChromeDummySchema = "_chrome_dummy_schema_for_unlocking"

// Checks whether the manager drops the request as a Chrome dummy secret write
// (ADR 0018).
func (m *Manager) dropsChromeDummyWrite(info RequestInfo) bool {
	write, ok := info.Payload.(WritePayload)
	return ok && m.ignoreChromeDummy && write.Object.Attributes["xdg:schema"] == ChromeDummySchema
}

// Records a request that is served without a prompt because it reveals no
// secret (ADR 0018), as a matching rule decides it (ADR 0005). Returns the
// request's ID. Errors with ErrDeniedByRule or ErrIgnored, wrapped with the
// rule's name, when a deny or ignore rule matches.
func (m *Manager) Passthrough(info RequestInfo) (RequestID, error) {
	if rule, ok := m.CheckRules(info); ok {
		return m.settleByRule(rule, info)
	}
	return m.settle(info, decisionNoSecret), nil
}

// Records the request as the given rule decides it. Returns the request's ID,
// and the rule's error wrapped with the rule's name.
func (m *Manager) settleByRule(rule RuleMatch, info RequestInfo) (RequestID, error) {
	d, err := rule.decide()
	return m.settle(info, d), err
}

// Returns err wrapped with the name of the rule that caused it.
func ruleError(err error, rule RuleLabel) error {
	return fmt.Errorf("%w: %s", err, rule)
}

// Records the request in History as refused unasked, and tells observers that
// it ended (ADR 0019). Returns the request's ID.
func (m *Manager) Refuse(info RequestInfo) RequestID {
	return m.settle(info, decisionNoOperation)
}

// Records in History a request that d settled without waiting for the user,
// and tells observers that it ended. Returns the request's ID.
func (m *Manager) settle(info RequestInfo, d Decision) RequestID {
	entry := m.newRequest(info).historyEntry(d)
	m.publishEnd(entry)
	return entry.Request.ID
}
