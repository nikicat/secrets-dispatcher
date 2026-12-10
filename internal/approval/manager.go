// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"context"
	"errors"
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

// Reports a request that earns no temporary rule.
var ErrEarnsNoRule = errors.New("request has no local executable for a temporary rule to match")

// Receives the manager's events, each in the goroutine that caused it.
type Observer interface {
	// Reports a request that now waits for the user.
	RequestCreated(Pending)
	// Reports a request that ended, with the entry that History records for it.
	RequestEnded(HistoryEntry)
	// Reports a temporary rule that was made, or whose expiry a later grant
	// extended.
	RuleAdded(MadeRule)
	// Reports a temporary rule that was removed before it expired.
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
	burstRules        []burstRule
	approvalWindow    time.Duration
	ignoreChromeDummy bool
	configRules       []ConfigRule
}

type ManagerConfig struct {
	// How long a request waits for user approval before it expires.
	Timeout time.Duration
	// The maximum number of ended requests that History keeps.
	HistoryMax int
	// How long the rule that an approval of items makes for the sender's
	// connection lasts (ADR 0004). Zero turns it off.
	ApprovalWindow time.Duration
	// True if the manager drops Chrome's dummy secret writes without asking
	// (ADR 0018). False otherwise.
	IgnoreChromeDummy bool
	// The rules from the config, resolved.
	Rules []ConfigRule
}

func NewManager(cfg ManagerConfig) *Manager {
	return &Manager{
		pending:           make(map[RequestID]*pendingRequest),
		timeout:           cfg.Timeout,
		observers:         make(map[Observer]struct{}),
		historyMax:        cfg.HistoryMax,
		approvalWindow:    cfg.ApprovalWindow,
		ignoreChromeDummy: cfg.IgnoreChromeDummy,
		configRules:       cfg.Rules,
	}
}

// Returns a manager that approves every request without asking.
func NewDisabledManager() *Manager {
	return &Manager{
		pending:    make(map[RequestID]*pendingRequest),
		disabled:   true,
		observers:  make(map[Observer]struct{}),
		historyMax: 100,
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

// Logs the end of the entry's request and records it in History, then runs
// wake when it is set, then tells the observers. A woken waiter's own log line
// and History read come after the end's, and no observer delays it.
func (m *Manager) finish(entry HistoryEntry, wake func()) {
	logResolved(entry)
	m.pushHistory(entry)
	if wake != nil {
		wake()
	}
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
// Returns the request's ID, and reports whether the user approved at a prompt.
// Errors as Verdict does.
func (m *Manager) RequireApproval(ctx context.Context, info RequestInfo) (id RequestID, prompted bool, err error) {
	entry, err := m.Verdict(ctx, info)
	return entry.Request.ID, err == nil && entry.Decision.EndsPending(), err
}

// Blocks until the user decides, unless a rule decides first (ADR 0004). Returns the History entry of the request's end. Errors
// with ErrDenied, ErrTimeout, ErrDeniedByRule, ErrIgnored or the context's
// error, unless the request was approved. When it returns, History holds the
// request, unless a burst rule or a disabled manager approved it. The observers
// may learn of the end only after it returns.
func (m *Manager) Verdict(ctx context.Context, info RequestInfo) (HistoryEntry, error) {
	switch {
	case m.disabled:
		return m.settleUnrecorded(info, decisionDisabled), nil
	case m.dropsChromeDummyWrite(info):
		return m.settle(info, decisionChromeDummy), ErrIgnored
	case m.burstCovers(info):
		return m.settleUnrecorded(info, decisionBurst), nil
	}
	if rule, ok := m.CheckRules(info); ok {
		return m.settleByRule(rule, info)
	}

	entry := m.Await(ctx, info)
	if entry.Decision.Resolution() == ResolutionCancelled && ctx.Err() != nil {
		return entry, ctx.Err()
	}
	return entry, entry.Decision.Resolution().err()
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

// Returns a new Request for info, and logs that it was created.
func (m *Manager) newRequest(info RequestInfo) *Request {
	req := info.newRecord()
	slog.LogAttrs(context.Background(), slog.LevelInfo, "request created", req.logAttrs()...)
	return req
}

// Logs the end of the entry's request.
func logResolved(entry HistoryEntry) {
	slog.LogAttrs(context.Background(), slog.LevelInfo, "request resolved", entry.logAttrs()...)
}

// Ends the pending request as Decide does, and runs settle before its waiter
// and the observers hear of the end. Errors as Decide does, and with admit's
// error, which keeps it pending.
func (m *Manager) resolve(id RequestID, d Decision, admit func(*Request) error, settle func(*Request)) error {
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
	p.outcome = p.Request.historyEntry(d)
	m.mu.Unlock()

	if d.Resolution().Approves() {
		m.addBurstRulesFor(p.Request)
	}
	if settle != nil {
		settle(p.Request)
	}
	m.finish(p.outcome, func() { close(p.done) })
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
// adds burst rules for the sender's connection (ADR 0004). Errors with
// ErrNotFound when no such request is pending.
func (m *Manager) Decide(id RequestID, d Decision) error {
	return m.resolve(id, d, nil, nil)
}

// Approves the pending request through the surface by, as Decide does, and
// adds the temporary rule it earns for d (ADR 0004). Errors as Decide does.
// Errors with ErrEarnsNoRule, approving nothing, when the request earns no
// rule.
func (m *Manager) ApproveAndAddRule(id RequestID, by Surface, d RuleDuration) error {
	var rule Rule
	return m.resolve(id, Approval(by), func(req *Request) (err error) {
		rule, err = req.EarnedRule()
		return err
	}, func(*Request) { m.addMadeRule(rule, d) })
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
		entry, err := m.settleByRule(rule, info)
		return entry.Request.ID, err
	}
	return m.settle(info, decisionNoSecret).Request.ID, nil
}

// Records the request as the given rule decides it. Returns its History entry,
// and errors as RuleMatch.decide does.
func (m *Manager) settleByRule(rule RuleMatch, info RequestInfo) (HistoryEntry, error) {
	d, err := rule.decide()
	return m.settle(info, d), err
}

// Records the request in History as refused unasked, and tells observers that
// it ended (ADR 0019). Returns the request's ID.
func (m *Manager) Refuse(info RequestInfo) RequestID {
	return m.settle(info, decisionNoOperation).Request.ID
}

// Ends the request at once as d decides it, records it in History and tells the
// observers. Returns its History entry.
func (m *Manager) settle(info RequestInfo, d Decision) HistoryEntry {
	entry := m.settledEntry(info, d)
	m.finish(entry, nil)
	return entry
}

// Ends the request as settle does, but keeps it out of History and from the
// observers, which bursts and a disabled manager would flood.
func (m *Manager) settleUnrecorded(info RequestInfo, d Decision) HistoryEntry {
	entry := m.settledEntry(info, d)
	logResolved(entry)
	return entry
}

// Returns the History entry of a new request that d ends at once, and logs its
// creation.
func (m *Manager) settledEntry(info RequestInfo, d Decision) HistoryEntry {
	return m.newRequest(info).historyEntry(d)
}
