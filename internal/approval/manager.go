// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// Reports a request that the user denied, or that Manager.Cancel ended.
var ErrDenied = errors.New("access denied by user")

// Reports a request that expired while it waited for approval.
var ErrTimeout = errors.New("approval request timed out")

// Reports an ID that names no pending request or rule.
var ErrNotFound = errors.New("not found")

// Reports a request dropped without asking the user, by an ignore trust rule
// or as a Chrome dummy secret write.
var ErrIgnored = errors.New("request ignored by trust rule")

// Reports a request that a trust rule with action "deny" denied.
var ErrDeniedByRule = errors.New("access denied by trust rule")

// Reports a request that Request.AutoApprovable rejects, so no auto-approve
// rule is made from it.
var ErrNotAutoApprovable = errors.New("request has no local executable for an auto-approve rule to match")

// Receives the manager's events, each in the goroutine that caused it.
type Observer interface {
	// Reports a request that now waits for the user.
	RequestCreated(Pending)
	// Reports a request that ended, with the entry that History records for it.
	RequestEnded(HistoryEntry)
	// Reports an auto-approve rule that was added, or whose expiry was extended.
	RuleAdded(AutoApproveRule)
	// Reports an auto-approve rule that was removed before it expired.
	RuleRemoved(AutoApproveRule)
}

// An Observer that ignores every event. An observer embeds it and overrides
// the methods for the events it reads.
type IgnoreEvents struct{}

func (IgnoreEvents) RequestCreated(Pending)      {}
func (IgnoreEvents) RequestEnded(HistoryEntry)   {}
func (IgnoreEvents) RuleAdded(AutoApproveRule)   {}
func (IgnoreEvents) RuleRemoved(AutoApproveRule) {}

// The one approval manager that every approval surface decides through
// (ADR 0007). Each access is a separate request, apart from the short
// approval cache (ADR 0004).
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

	cache approvalCache

	autoApproveMu       sync.Mutex
	autoApproveRules    []AutoApproveRule
	autoApproveDuration time.Duration
	trustedSigners      []TrustedSigner
	ignoreChromeDummy   bool
	trustRules          []TrustRule
}

type ManagerConfig struct {
	// How long a request waits for user approval before it expires.
	Timeout time.Duration
	// The maximum number of ended requests that History keeps.
	HistoryMax int
	// How long the user's approval of an item also approves later requests from
	// the same sender for that item. Zero turns this off.
	ApprovalWindow time.Duration
	// How long an auto-approve rule lasts after it is added.
	AutoApproveDuration time.Duration
	TrustedSigners      []TrustedSigner
	// True if the manager drops Chrome's dummy secret writes without asking
	// (ADR 0018). False otherwise.
	IgnoreChromeDummy bool
	// The persistent rules from the config that approve, deny or ignore requests.
	TrustRules []TrustRule
}

func NewManager(cfg ManagerConfig) *Manager {
	return &Manager{
		pending:             make(map[RequestID]*pendingRequest),
		timeout:             cfg.Timeout,
		observers:           make(map[Observer]struct{}),
		historyMax:          cfg.HistoryMax,
		cache:               approvalCache{window: cfg.ApprovalWindow},
		autoApproveDuration: cfg.AutoApproveDuration,
		trustedSigners:      cfg.TrustedSigners,
		ignoreChromeDummy:   cfg.IgnoreChromeDummy,
		trustRules:          cfg.TrustRules,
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

// Records the entry in History, and tells observers that its request ended.
func (m *Manager) publishEnd(entry HistoryEntry) {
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

// Adds the given entry directly to History. For testing only.
func (m *Manager) AddHistoryEntry(entry HistoryEntry) {
	m.pushHistory(entry)
}

// Blocks until the user decides, unless a rule decides first (ADR 0004).
// Reports whether the user approved at a prompt. Errors with
// ErrDenied, ErrTimeout, ErrDeniedByRule, ErrIgnored or the context's error.
// History and the observers may learn of the end only after it returns.
func (m *Manager) RequireApproval(ctx context.Context, info RequestInfo) (prompted bool, err error) {
	if m.disabled {
		return false, nil
	}

	if m.dropsChromeDummyWrite(info) {
		m.record(ResolutionIgnored, info)
		return false, ErrIgnored
	}

	if rule, ok := m.CheckAutoApproveRules(info); ok {
		slog.Info("auto-approve rule matched", "rule", rule)
		m.record(ResolutionAutoApproved, info)
		return false, nil
	}

	if rule, ok := m.CheckTrustRules(info); ok {
		return false, m.settleByRule(rule, info)
	}

	entry := m.Await(ctx, info)
	if entry.Resolution == ResolutionCancelled && ctx.Err() != nil {
		return false, ctx.Err()
	}
	return entry.Resolution.Approves(), entry.Resolution.err()
}

// Requires approval of the read as RequireApproval does, unless the sender
// recently had every object it reads approved (ADR 0004).
func (m *Manager) RequireRead(ctx context.Context, sender SenderInfo, read GetSecretPayload) (prompted bool, err error) {
	if m.cache.covers(sender, read.Objects.Paths()) {
		return false, nil
	}
	return m.RequireApproval(ctx, RequestInfo{SenderInfo: sender, Payload: read})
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
		m.Cancel(p.ID) //nolint:errcheck // resolved meanwhile is fine
		<-p.done
	}
	return p.outcome
}

// Adds the request as pending, tells observers it was created, and returns it
// without waiting. It expires after the manager's timeout unless it is resolved
// first (ADR 0004).
func (m *Manager) addPending(info RequestInfo) *pendingRequest {
	req := info.newRecord()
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
			m.resolve(req.ID, ResolutionExpired, nil, nil) //nolint:errcheck // resolved meanwhile is fine
		})
	}
	m.mu.Unlock()
	return p
}

// Ends the pending request with the given id and resolution, and runs settle
// before its waiter and the observers hear of the end. Errors with ErrNotFound
// when no such request is pending, and with admit's error, which keeps it pending.
func (m *Manager) resolve(id RequestID, res Resolution, admit func(*Request) error, settle func(*Request)) error {
	return m.end(id, func(req *Request) HistoryEntry { return req.historyEntry(res) }, admit, settle)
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
	close(p.done)
	m.publishEnd(p.outcome)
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

// Approves the pending request with the given id and caches the approval of its
// items. Errors with ErrNotFound when no such request is pending.
func (m *Manager) Approve(id RequestID) error {
	return m.resolve(id, ResolutionApproved, nil, m.cacheApproval)
}

// Records the user's approval of the objects that the request names, so that
// the sender's reads of them need no prompt for a while (ADR 0004).
func (m *Manager) cacheApproval(req *Request) {
	if secret, ok := req.Payload.(secretPayload); ok {
		m.cache.record(req.SenderInfo, secret.objects().Paths()...)
	}
}

// Approves the request as Approve does, errors included, and adds an
// auto-approve rule for requests like it (ADR 0004). Errors with
// ErrNotAutoApprovable, approving nothing, unless Request.AutoApprovable holds.
func (m *Manager) ApproveAndAutoApprove(id RequestID) error {
	var scope AutoApproveScope
	return m.resolve(id, ResolutionApproved, func(req *Request) (err error) {
		scope, err = req.AutoApproveScope()
		return err
	}, func(req *Request) {
		m.cacheApproval(req)
		m.AddAutoApproveRule(scope, req.SenderInfo.InvokerName())
	})
}

// Ends the pending request with the given id as denied by the user. Cancel ends
// it with no decision. Errors with ErrNotFound when no such request is pending.
func (m *Manager) Deny(id RequestID) error {
	return m.resolve(id, ResolutionDenied, nil, nil)
}

// Ends the pending request with the given id as cancelled, recording no decision
// by the user. Errors with ErrNotFound when no such request is pending.
func (m *Manager) Cancel(id RequestID) error {
	return m.resolve(id, ResolutionCancelled, nil, nil)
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

// Approves a pending gpg_sign request with what the daemon got for it. A failed
// or missing gpg run is approved too, and the thin client then fails as
// GPGResult.ForGit says.
// Errors with ErrNotFound when no request with that id is pending.
func (m *Manager) ApproveGPGSign(id RequestID, res GPGResult) error {
	return m.end(id, func(req *Request) HistoryEntry {
		entry := req.historyEntry(ResolutionApproved)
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

// Returns the first configured trust rule that matches the request.
func (m *Manager) CheckTrustRules(info RequestInfo) (TrustRule, bool) {
	i := slices.IndexFunc(m.trustRules, func(r TrustRule) bool { return r.matches(info) })
	if i < 0 {
		return TrustRule{}, false
	}
	return m.trustRules[i], true
}

// Returns the configured trust rules.
func (m *Manager) ListTrustRules() []TrustRule {
	return m.trustRules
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
// secret (ADR 0018), as a matching trust rule decides it (ADR 0005). Errors with ErrDeniedByRule or ErrIgnored, wrapped with
// the rule's name, when a deny or ignore rule matches.
func (m *Manager) Passthrough(info RequestInfo) error {
	if rule, ok := m.CheckTrustRules(info); ok {
		return m.settleByRule(rule, info)
	}
	m.record(ResolutionAutoApproved, info)
	return nil
}

// Records the request as the given trust rule decides it, and returns the rule's
// error wrapped with the rule's name.
func (m *Manager) settleByRule(rule TrustRule, info RequestInfo) error {
	slog.Info("trust rule matched", "rule_name", rule.Name, "action", rule.Action)
	res, err := rule.Action.outcome()
	m.record(res, info)
	if err != nil {
		return ruleError(err, rule.Name)
	}
	return nil
}

// Returns err wrapped with the name of the rule that caused it.
func ruleError(err error, rule string) error {
	return fmt.Errorf("%w: %s", err, rule)
}

// Records in History a request that was settled without waiting for the user,
// and tells observers that it ended.
func (m *Manager) record(res Resolution, info RequestInfo) {
	m.publishEnd(info.newRecord().historyEntry(res))
}
