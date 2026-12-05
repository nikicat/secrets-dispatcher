// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/google/uuid"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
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

type RequestType string

const (
	RequestTypeGetSecret RequestType = "get_secret"
	RequestTypeSearch    RequestType = "search"
	RequestTypeDelete    RequestType = "delete"
	RequestTypeWrite     RequestType = "write"
	RequestTypeSSHSign   RequestType = "ssh_sign"
	RequestTypeUnlock    RequestType = "unlock"
)

// What a caller knows about one request before the manager decides on it: the
// envelope and the payload of its kind (ADR 0015).
type RequestInfo struct {
	SenderInfo SenderInfo
	Payload    Payload
}

// Returns the request's type, which its payload decides.
func (info RequestInfo) Type() RequestType { return info.Payload.Type() }

// Returns the request as a gpg_sign request, or false for any other request.
func (info RequestInfo) GPGSign() (GPGSignRequest, bool) {
	sign, ok := info.Payload.(*GPGSignInfo)
	return GPGSignRequest{Sign: sign, Sender: info.SenderInfo}, ok && sign != nil
}

// Returns what a search request searches for, or false for any other request.
func (info RequestInfo) Search() (SearchPayload, bool) {
	search, ok := info.Payload.(SearchPayload)
	return search, ok
}

// Returns a new record of the request, created now.
func (info RequestInfo) newRecord() *Request {
	return &Request{
		ID:          RequestID(uuid.New().String()),
		RequestInfo: info,
		CreatedAt:   time.Now(),
	}
}

// Identifies one approval request for its whole life.
type RequestID string

// A secret access request. The Manager holds it as pending while it waits for
// the user, and History keeps it once it is settled.
type Request struct {
	ID RequestID
	RequestInfo
	CreatedAt time.Time
}

// A request that waits for the user's decision.
type Pending struct {
	*Request
	// When the request ends with ResolutionExpired, unless it ends otherwise
	// first (ADR 0004).
	ExpiresAt time.Time
}

// Checks whether the request has expired by the given time.
func (p Pending) expired(now time.Time) bool {
	return !p.ExpiresAt.After(now)
}

// A pending request as the Manager holds it. It ends exactly once, through
// Manager.resolve.
type pendingRequest struct {
	Pending
	// Closed when the request ends, after the outcome field is set.
	done    chan struct{}
	outcome HistoryEntry
	// Ends the request at ExpiresAt.
	expiry *time.Timer
}

// Checks whether an auto-approve rule made from this request could match a
// later one. Rules match only on the invoker's executable (ADR 0005), which a
// tunnelled request and one with an unresolved invoker lack.
func (r *Request) AutoApprovable() bool {
	_, ok := r.SenderInfo.invokerExe()
	return ok
}

// Returns the scope of an auto-approve rule that covers requests like this one
// (ADR 0004). Errors with ErrNotAutoApprovable when the request is not
// AutoApprovable.
func (r *Request) AutoApproveScope() (AutoApproveScope, error) {
	exe, ok := r.SenderInfo.invokerExe()
	if !ok {
		return AutoApproveScope{}, ErrNotAutoApprovable
	}
	return AutoApproveScope{InvokerExe: exe, RequestType: r.Type(), Payload: r.Payload.autoApproveScope()}, nil
}

type Resolution string

const (
	ResolutionApproved     Resolution = "approved"
	ResolutionDenied       Resolution = "denied"
	ResolutionExpired      Resolution = "expired"
	ResolutionCancelled    Resolution = "cancelled"
	ResolutionAutoApproved Resolution = "auto_approved"
	ResolutionIgnored      Resolution = "ignored"
)

var resolutions = []Resolution{
	ResolutionApproved, ResolutionDenied, ResolutionExpired,
	ResolutionCancelled, ResolutionAutoApproved, ResolutionIgnored,
}

// Checks whether the request was approved, by the user or by a rule.
func (r Resolution) Approves() bool {
	return r == ResolutionApproved || r == ResolutionAutoApproved
}

// Returns nil when the resolution approves the request, ErrTimeout when the
// request expired, and ErrDenied otherwise.
func (r Resolution) err() error {
	switch {
	case r.Approves():
		return nil
	case r == ResolutionExpired:
		return ErrTimeout
	}
	return ErrDenied
}

// Errors when the text is not one of the Resolution constants.
func (r *Resolution) UnmarshalText(text []byte) error {
	v := Resolution(text)
	if !slices.Contains(resolutions, v) {
		return fmt.Errorf("unknown resolution %q", text)
	}
	*r = v
	return nil
}

type HistoryEntry struct {
	Request    *Request
	Resolution Resolution
	ResolvedAt time.Time
	// Set only by ApproveGPGSign and RecordAutoApprovedGPGSign.
	gpgResult GPGResult
}

// Returns the History entry that records the request as ending now with the
// given resolution.
func (r *Request) historyEntry(res Resolution) HistoryEntry {
	return HistoryEntry{Request: r, Resolution: res, ResolvedAt: time.Now()}
}

// Identifies one auto-approve rule for its whole life.
type AutoApproveRuleID string

// A temporary rule that auto-approves requests like one the user approved
// (ADR 0004). InvokerName is for display only.
type AutoApproveRule struct {
	ID          AutoApproveRuleID    `json:"id"`
	InvokerName procutil.ProcessName `json:"invoker_name"`
	AutoApproveScope
	ExpiresAt time.Time `json:"expires_at"`
}

// The requests that an auto-approve rule covers: those of its type from its
// invoker, whose payload its PayloadScope covers.
type AutoApproveScope struct {
	InvokerExe  procutil.Path `json:"invoker_exe,omitempty"`
	RequestType RequestType   `json:"request_type"`
	Payload     PayloadScope  `json:"data"`
}

// The scope decoders by request type.
var scopeDecoders = map[RequestType]func([]byte) (PayloadScope, error){
	RequestTypeGetSecret: decodeScope[SecretScope],
	RequestTypeUnlock:    decodeScope[SecretScope],
	RequestTypeWrite:     decodeScope[SecretScope],
	RequestTypeDelete:    decodeScope[SecretScope],
	RequestTypeSearch:    decodeScope[SearchScope],
	RequestTypeSSHSign:   decodeScope[SSHSignScope],
	RequestTypeGPGSign:   decodeScope[GPGSignScope],
}

func decodeScope[S PayloadScope](data []byte) (PayloadScope, error) {
	var s S
	err := json.Unmarshal(data, &s)
	return s, err
}

// Decodes the payload scope as the request type says, and keeps the scope of a
// type that this build does not know as it was sent. Errors when the scope
// does not decode as its type's.
func (s *AutoApproveScope) UnmarshalJSON(data []byte) error {
	type plain AutoApproveScope
	w := struct {
		*plain
		Payload json.RawMessage `json:"data"`
	}{plain: (*plain)(s)}
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	decode, ok := scopeDecoders[s.RequestType]
	if !ok {
		s.Payload = otherScope(w.Payload)
		return nil
	}
	scope, err := decode(w.Payload)
	if err != nil {
		return fmt.Errorf("scope of %s requests: %w", s.RequestType, err)
	}
	s.Payload = scope
	return nil
}

func (s AutoApproveScope) Equal(o AutoApproveScope) bool {
	return s.InvokerExe == o.InvokerExe && s.RequestType == o.RequestType && reflect.DeepEqual(s.Payload, o.Payload)
}

// Decodes the scope as AutoApproveScope.UnmarshalJSON does, which would
// otherwise take the whole decode and drop the rule's own fields.
func (r *AutoApproveRule) UnmarshalJSON(data []byte) error {
	var own struct {
		ID          AutoApproveRuleID    `json:"id"`
		InvokerName procutil.ProcessName `json:"invoker_name"`
		ExpiresAt   time.Time            `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &own); err != nil {
		return err
	}
	r.ID, r.InvokerName, r.ExpiresAt = own.ID, own.InvokerName, own.ExpiresAt
	return json.Unmarshal(data, &r.AutoApproveScope)
}

func (r AutoApproveRule) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.Any("rule_id", r.ID),
		slog.String("invoker", string(r.InvokerName)),
		slog.Any("type", r.RequestType),
		slog.Any("scope", r.Payload),
		slog.Time("expires_at", r.ExpiresAt),
	}
	return slog.GroupValue(attrs...)
}

// Checks whether the rule has expired by the given time.
func (r AutoApproveRule) expired(now time.Time) bool {
	return !r.ExpiresAt.After(now)
}

// Checks whether the scope covers the given request.
func (s AutoApproveScope) matches(info RequestInfo) bool {
	exe, ok := info.SenderInfo.invokerExe()
	return ok && s.InvokerExe == exe && s.RequestType == info.Type() && s.Payload.covers(info.Payload)
}

// The collections whose items an auto-approve rule covers. AnyCollection covers
// every item, including an item in no collection. OnlyCollection covers only
// the items of the named collection.
type CollectionScope struct {
	name dbustypes.CollectionName
	only bool
}

var AnyCollection CollectionScope

func OnlyCollection(name dbustypes.CollectionName) CollectionScope {
	return CollectionScope{name: name, only: true}
}

// Checks whether the given object lies in a collection that the scope covers.
func (c CollectionScope) covers(obj SecretObject) bool {
	if !c.only {
		return true
	}
	return obj.Collection != nil && *obj.Collection == c.name
}

// Returns the collection name, or for AnyCollection an empty group, which slog
// leaves out.
func (c CollectionScope) LogValue() slog.Value {
	if !c.only {
		return slog.GroupValue()
	}
	return slog.StringValue(string(c.name))
}

func (c CollectionScope) MarshalJSON() ([]byte, error) {
	if !c.only {
		return []byte("null"), nil
	}
	return json.Marshal(c.name)
}

func (c *CollectionScope) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*c = AnyCollection
		return nil
	}
	var name dbustypes.CollectionName
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	*c = OnlyCollection(name)
	return nil
}

// The default lifetime of an auto-approve rule (ADR 0004).
const DefaultAutoApproveDuration = 2 * time.Minute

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
	// How long an auto-approve rule lasts after it is added. Zero means
	// DefaultAutoApproveDuration.
	AutoApproveDuration time.Duration
	TrustedSigners      []TrustedSigner
	// True if the manager drops Chrome's dummy secret writes without asking. False
	// otherwise.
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
		autoApproveDuration: cmp.Or(cfg.AutoApproveDuration, DefaultAutoApproveDuration),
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
		m.AddAutoApproveRule(scope, req.SenderInfo.InvokerName)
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

// Caches an approval of the item at the given path for the given sender, as if
// the user had approved it.
func (m *Manager) CacheItemForSender(senderInfo SenderInfo, itemPath dbus.ObjectPath) {
	m.cache.record(senderInfo, itemPath)
}

// Claims the given client name for a bus. Reports false when another bus
// already holds the name, so that one name never stands for two buses at once.
func (m *Manager) ClaimClient(name ClientName) (ClientClaim, bool) {
	return m.cache.claim(name)
}

// Releases the claim after its bus has stopped, and forgets the approvals
// cached under it.
func (m *Manager) ReleaseClient(c ClientClaim) {
	m.cache.release(c)
}

func (m *Manager) AutoApproveDuration() time.Duration {
	return m.autoApproveDuration
}

// Adds a rule with the given scope for the duration that
// Manager.AutoApproveDuration returns, and returns its ID. When a rule with that
// scope exists, extends that rule's expiry instead and returns its ID.
func (m *Manager) AddAutoApproveRule(scope AutoApproveScope, invokerName procutil.ProcessName) AutoApproveRuleID {
	expiresAt := time.Now().Add(m.AutoApproveDuration())

	var rule AutoApproveRule
	msg := "auto-approve rule added"
	m.autoApproveMu.Lock()
	if i := slices.IndexFunc(m.autoApproveRules, func(r AutoApproveRule) bool { return r.AutoApproveScope.Equal(scope) }); i >= 0 {
		m.autoApproveRules[i].ExpiresAt = expiresAt
		rule = m.autoApproveRules[i]
		msg = "auto-approve rule refreshed"
	} else {
		rule = AutoApproveRule{
			ID:               AutoApproveRuleID(uuid.New().String()),
			InvokerName:      invokerName,
			AutoApproveScope: scope,
			ExpiresAt:        expiresAt,
		}
		m.autoApproveRules = append(m.autoApproveRules, rule)
	}
	m.autoApproveMu.Unlock()

	m.notify(func(o Observer) { o.RuleAdded(rule) })
	slog.Info(msg, "rule", rule)
	return rule.ID
}

// Returns the first active auto-approve rule that matches the request.
func (m *Manager) CheckAutoApproveRules(info RequestInfo) (AutoApproveRule, bool) {
	m.autoApproveMu.Lock()
	defer m.autoApproveMu.Unlock()

	rules := m.activeRules()
	i := slices.IndexFunc(rules, func(r AutoApproveRule) bool { return r.matches(info) })
	if i < 0 {
		return AutoApproveRule{}, false
	}
	return rules[i], true
}

// Drops the expired auto-approve rules and returns the ones still active. The
// caller holds autoApproveMu, and the result is valid only while it does.
func (m *Manager) activeRules() []AutoApproveRule {
	now := time.Now()
	m.autoApproveRules = slices.DeleteFunc(m.autoApproveRules, func(r AutoApproveRule) bool {
		return r.expired(now)
	})
	return m.autoApproveRules
}

// Returns the auto-approve rules that have not expired, never nil.
func (m *Manager) ListAutoApproveRules() []AutoApproveRule {
	m.autoApproveMu.Lock()
	defer m.autoApproveMu.Unlock()

	return append([]AutoApproveRule{}, m.activeRules()...)
}

// Returns the configured trusted signers, never nil.
func (m *Manager) ListTrustedSigners() []TrustedSigner {
	return append([]TrustedSigner{}, m.trustedSigners...)
}

// Adds an auto-approve rule made from the cancelled request with the given ID.
// Errors with ErrNotFound when no cancelled request has that ID, and as
// Request.AutoApproveScope does otherwise.
func (m *Manager) AddRuleFromCancelled(id RequestID) error {
	entry, ok := m.GetHistoryEntry(id)
	if !ok || entry.Resolution != ResolutionCancelled {
		return ErrNotFound
	}
	scope, err := entry.Request.AutoApproveScope()
	if err != nil {
		return err
	}
	m.AddAutoApproveRule(scope, entry.Request.SenderInfo.InvokerName)
	return nil
}

// Removes the auto-approve rule with the given ID. Errors with ErrNotFound when
// there is none.
func (m *Manager) RemoveAutoApproveRule(id AutoApproveRuleID) error {
	m.autoApproveMu.Lock()
	i := slices.IndexFunc(m.autoApproveRules, func(r AutoApproveRule) bool { return r.ID == id })
	if i < 0 {
		m.autoApproveMu.Unlock()
		return ErrNotFound
	}
	removed := m.autoApproveRules[i]
	m.autoApproveRules = slices.Delete(m.autoApproveRules, i, i+1)
	m.autoApproveMu.Unlock()

	m.notify(func(o Observer) { o.RuleRemoved(removed) })
	slog.Info("auto-approve rule removed", "rule", removed)
	return nil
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
	for _, p := range s.ProcessChain {
		if p.PID == s.PID {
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

// Checks whether the manager drops the request as a Chrome dummy secret write.
func (m *Manager) dropsChromeDummyWrite(info RequestInfo) bool {
	write, ok := info.Payload.(WritePayload)
	return ok && m.ignoreChromeDummy && write.Object.Attributes["xdg:schema"] == ChromeDummySchema
}

// Records a request that is served without a prompt, as a matching trust rule
// decides it (ADR 0005). Errors with ErrDeniedByRule or ErrIgnored, wrapped with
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
