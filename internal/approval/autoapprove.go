package approval

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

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
	RequestTypeHTTP:      decodeScope[HTTPScope],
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

// Adds an auto-approve rule made from the cancelled request with the given ID.
// A denied or expired request earns none (ADR 0004). Errors with ErrNotFound
// when no cancelled request has that ID, and as Request.AutoApproveScope does
// otherwise.
func (m *Manager) AddRuleFromCancelled(id RequestID) error {
	entry, ok := m.GetHistoryEntry(id)
	if !ok || entry.Resolution != ResolutionCancelled {
		return ErrNotFound
	}
	scope, err := entry.Request.AutoApproveScope()
	if err != nil {
		return err
	}
	m.AddAutoApproveRule(scope, entry.Request.SenderInfo.InvokerName())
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
