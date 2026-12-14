package approval

import (
	"cmp"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Identifies a rule that an approval made, for its whole life.
type RuleID string

// A decision made in advance about the requests whose requester, operation
// and parameter values it matches (docs/ARCHITECTURE.md, Terms; ADR 0020).
// ConfigRule and MadeRule say where a rule comes from and how long it lasts.
type Rule struct {
	Action RuleAction `yaml:"action,omitempty" json:"action,omitempty"`
	// Matched against the client the request came through. The session bus is
	// ClientLocal, and ClientFromSocket names a forwarded bus.
	Client  Glob            `yaml:"client,omitempty" json:"client,omitzero"`
	Process *ProcessMatcher `yaml:"process,omitempty" json:"process,omitempty"`
	// The operations that the rule decides. Empty means every operation.
	Operation Globs `yaml:"operation,omitempty" json:"operation,omitempty"`
	// Each must match the parameter of its name. A parameter with several values
	// matches as matchesItems says, and a request without the parameter does not
	// match.
	Params map[ParamName]Globs `yaml:"params,omitempty" json:"params,omitempty"`
}

// A rule from the config file, which lasts until the config changes. As
// decoded, an empty Action means RuleApprove, and an empty Client matches
// every client for a deny rule and only the session bus for any other;
// Resolve fills them in.
type ConfigRule struct {
	Name RuleLabel `yaml:"name,omitempty" json:"name,omitempty"`
	Rule `yaml:",inline"`
}

// A temporary rule, which an approval made and which expires (ADR 0004).
type MadeRule struct {
	ID RuleID `json:"id"`
	Rule
	ExpiresAt time.Time `json:"expires_at"`
}

// An item that one bus connection may read without asking until the rule
// expires. Every approval of items makes one per item for the connection that
// asked (ADR 0004, ADR 0020).
type burstRule struct {
	conn      connection
	item      string
	expiresAt time.Time
}

// A config rule's name, or the ID of a rule that an approval made. Names may
// repeat.
type RuleLabel string

// The rule that decided a request.
type RuleMatch struct {
	Rule
	Label RuleLabel
}

func (r RuleMatch) LogValue() slog.Value {
	return slog.GroupValue(slog.String("rule", string(r.Label)), slog.Any("action", r.Action), slog.Any("operation", r.Operation))
}

func (r MadeRule) LogValue() slog.Value {
	return slog.GroupValue(slog.String("rule", string(r.ID)), slog.Any("operation", r.Operation), slog.Time("expires_at", r.ExpiresAt))
}

var (
	anyClient   = MustGlob("*")
	localClient = MustGlob(string(ClientLocal))
)

// Returns the rule with its defaults resolved.
func (c ConfigRule) Resolve() ConfigRule {
	c.Action = cmp.Or(c.Action, RuleApprove)
	if c.Client.IsZero() {
		c.Client = localClient
		if c.Action == RuleDeny {
			c.Client = anyClient
		}
	}
	return c
}

// Returns each rule with its defaults resolved.
func ResolveRules(rules []ConfigRule) []ConfigRule {
	out := make([]ConfigRule, len(rules))
	for i, c := range rules {
		out[i] = c.Resolve()
	}
	return out
}

// Errors when the rule holds an empty glob, or when it ignores a request other
// than a secret write (ADR 0018).
func (r Rule) Validate() error {
	if slices.ContainsFunc(r.Operation, Glob.IsZero) {
		return fmt.Errorf("operation: %w", errEmptyGlob)
	}
	for name, gs := range r.Params {
		if len(gs) == 0 || slices.ContainsFunc(gs, Glob.IsZero) {
			return fmt.Errorf("params: %s: %w", name, errEmptyGlob)
		}
	}
	if r.Action == RuleIgnore && (len(r.Operation) == 0 || slices.ContainsFunc(r.Operation, func(g Glob) bool {
		return g.String() != string(OperationSecretWrite)
	})) {
		return fmt.Errorf("action %q requires operation %q", r.Action, OperationSecretWrite)
	}
	return nil
}

// Checks whether the request comes from the rule's requester and performs one
// of its operations with parameter values that it matches (ADR 0005,
// ADR 0020).
func (r Rule) matches(info RequestInfo) bool {
	if !r.Client.Matches(string(info.SenderInfo.Client)) {
		return false
	}
	if r.Process != nil && !r.Process.matches(info.SenderInfo) {
		return false
	}
	if !r.Operation.Admits(string(info.Payload.Operation())) {
		return false
	}
	params := info.Payload.Params()
	for name, gs := range r.Params {
		if !matchesItems(r.Action, params.Values(name), gs.Matches) {
			return false
		}
	}
	return true
}

// One bus connection of one running process: the sender's unique name on the
// bus that held the client name under one claim (ADR 0004).
type connection struct {
	client ClientName
	claim  claimGen
	sender sender.UniqueName
}

// Returns the sender's connection, or false when the sender has no unique bus
// name, since another process could then take its place (ADR 0004).
func (s SenderInfo) connection() (connection, bool) {
	if s.Sender == nil {
		return connection{}, false
	}
	return connection{s.Client, s.claim, *s.Sender}, true
}

// Checks whether the request earns a temporary rule, as EarnedRule decides.
func (r *Request) EarnsRule() bool {
	_, err := r.EarnedRule()
	return err == nil
}

// Returns the temporary rule the request earns, for any item and label, since a
// retried write creates the item anew (ADR 0004, ADR 0020). Errors with
// ErrEarnsNoRule when the invoker's executable is unknown, as for a tunnelled request (ADR 0005).
func (r *Request) EarnedRule() (Rule, error) {
	exe, ok := r.SenderInfo.invokerExe()
	if !ok {
		return Rule{}, ErrEarnsNoRule
	}
	rule := exactApproveRule(r.SenderInfo.Client, r.Payload.Operation(), slices.DeleteFunc(slices.Clone(r.Payload.Params()), func(p Param) bool {
		return p.Name == ParamItem || p.Name == ParamLabel
	}))
	rule.Process = &ProcessMatcher{Invoker: LiteralGlob(string(exe))}
	return rule, nil
}

// Returns the rule that approves the client's operation when each of the
// parameters has exactly the given values.
func exactApproveRule(client ClientName, op OperationName, params Params) Rule {
	return Rule{
		Action:    RuleApprove,
		Client:    LiteralGlob(string(client)),
		Operation: Globs{LiteralGlob(string(op))},
		Params:    literalParams(params),
	}
}

// Returns each parameter's values as globs that match only them.
func literalParams(ps Params) map[ParamName]Globs {
	if len(ps) == 0 {
		return nil
	}
	m := make(map[ParamName]Globs, len(ps))
	for _, p := range ps {
		var gs Globs
		for _, v := range p.Values {
			if g := LiteralGlob(v); !slices.Contains(gs, g) {
				gs = append(gs, g)
			}
		}
		m[p.Name] = gs
	}
	return m
}

// What a matching rule does with a request (ADR 0005).
type RuleAction string

const (
	RuleApprove RuleAction = "approve"
	// Drops the request silently. Rule.Validate allows it only for secret
	// writes (ADR 0018).
	RuleIgnore RuleAction = "ignore"
	RuleDeny   RuleAction = "deny"
)

// Errors when text names an unknown action. Empty text leaves the action empty.
func (a *RuleAction) UnmarshalText(text []byte) error {
	switch v := RuleAction(text); v {
	case "", RuleApprove, RuleIgnore, RuleDeny:
		*a = v
	default:
		return fmt.Errorf("action must be %q, %q or %q, got %q", RuleApprove, RuleIgnore, RuleDeny, v)
	}
	return nil
}

// Checks whether the action withholds what the request asks for. A
// restrictive rule fires when any value of a parameter matches, and a
// permissive one only when every value does (ADR 0005).
func (a RuleAction) Restrictive() bool {
	return a == RuleDeny || a == RuleIgnore
}

// Checks whether a rule with the action matches a parameter's values: any
// value for a restrictive action, and every value of a non-empty list for a
// permissive one (ADR 0005).
func matchesItems[T any](action RuleAction, items []T, match func(T) bool) bool {
	if action.Restrictive() {
		return slices.ContainsFunc(items, match)
	}
	return len(items) > 0 && !slices.ContainsFunc(items, func(it T) bool { return !match(it) })
}

// Returns how a request ends when a rule with this action decides it (ADR 0005).
func (a RuleAction) outcome() Resolution {
	switch a {
	case RuleIgnore:
		return ResolutionIgnored
	case RuleDeny:
		return ResolutionDenied
	}
	return ResolutionApproved
}

// The longest a temporary rule may last (ADR 0004).
const MaxRuleDuration = 24 * time.Hour

var ErrRuleDuration = fmt.Errorf("rule duration must be above 0 and at most %s", MaxRuleDuration)

// How long a temporary rule lasts. ParseRuleDuration and UnmarshalText return
// only durations within bounds. The zero value is not one.
type RuleDuration struct{ d time.Duration }

// Errors with ErrRuleDuration when d is out of bounds.
func ParseRuleDuration(d time.Duration) (RuleDuration, error) {
	if d <= 0 || d > MaxRuleDuration {
		return RuleDuration{}, fmt.Errorf("%w: %s", ErrRuleDuration, d)
	}
	return RuleDuration{d}, nil
}

// Returns the rule duration that d is. Panics when it is out of bounds.
func MustParseRuleDuration(d time.Duration) RuleDuration {
	parsed, err := ParseRuleDuration(d)
	if err != nil {
		panic(err)
	}
	return parsed
}

func (d RuleDuration) Duration() time.Duration { return d.d }

// Errors with ErrRuleDuration when the Go duration text, such as "10m", is out
// of bounds.
func (d *RuleDuration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d, err = ParseRuleDuration(parsed)
	return err
}

// A temporary rule that an approval earned, held until its waiter keeps it. A
// rule never kept is dropped, since a failed signature earns none (ADR 0004).
// The zero HeldRule holds no rule.
type HeldRule struct {
	m    *Manager
	rule Rule
	d    RuleDuration
}

// Adds the held rule, and tells the observers of it.
func (h HeldRule) Keep() {
	if h.m != nil {
		h.m.addMadeRule(h.rule, h.d)
	}
}

// Adds the temporary rule to expire after d, and returns it. When an equal
// rule exists, keeps the later of the two expiries, so a second grant never
// shortens a rule.
func (m *Manager) addMadeRule(rule Rule, d RuleDuration) MadeRule {
	expires := time.Now().Add(d.d)
	msg := "rule added"
	m.rulesMu.Lock()
	var made MadeRule
	if i := slices.IndexFunc(m.madeRules, func(r MadeRule) bool { return reflect.DeepEqual(r.Rule, rule) }); i >= 0 {
		if !expires.After(m.madeRules[i].ExpiresAt) {
			made = m.madeRules[i]
			m.rulesMu.Unlock()
			return made
		}
		m.madeRules[i].ExpiresAt = expires
		made = m.madeRules[i]
		msg = "rule refreshed"
	} else {
		made = MadeRule{ID: RuleID(uuid.New().String()), Rule: rule, ExpiresAt: expires}
		m.madeRules = append(m.madeRules, made)
	}
	m.rulesMu.Unlock()

	m.notify(func(o Observer) { o.RuleAdded(made) })
	slog.Info(msg, "rule", made)
	return made
}

// Adds the burst rules that let the sender's connection read the items for
// the approval window (ADR 0004).
func (m *Manager) addBurstRules(s SenderInfo, items []string) {
	conn, ok := s.connection()
	if !ok || m.approvalWindow == 0 {
		return
	}
	expires := time.Now().Add(m.approvalWindow)
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	for _, item := range items {
		if i := slices.IndexFunc(m.burstRules, func(b burstRule) bool { return b.conn == conn && b.item == item }); i >= 0 {
			m.burstRules[i].expiresAt = expires
		} else {
			m.burstRules = append(m.burstRules, burstRule{conn, item, expires})
		}
	}
}

// Adds the burst rules that an approval of the request makes.
func (m *Manager) addBurstRulesFor(req *Request) {
	m.addBurstRules(req.SenderInfo, req.Payload.Params().Values(ParamItem))
}

// Lets the sender's connection read the item for the approval window, as if
// the user had approved a read of it.
func (m *Manager) CacheItemForSender(s SenderInfo, item dbus.ObjectPath) {
	m.addBurstRules(s, []string{string(item)})
}

// Checks whether burst rules let the request's connection read every item
// that it reads.
func (m *Manager) burstCovers(info RequestInfo) bool {
	conn, ok := info.SenderInfo.connection()
	items := info.Payload.Params().Values(ParamItem)
	if !ok || info.Payload.Operation() != OperationSecretRead || len(items) == 0 {
		return false
	}
	now := time.Now()
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	m.burstRules = slices.DeleteFunc(m.burstRules, func(b burstRule) bool { return !b.expiresAt.After(now) })
	return !slices.ContainsFunc(items, func(item string) bool {
		return !slices.ContainsFunc(m.burstRules, func(b burstRule) bool { return b.conn == conn && b.item == item })
	})
}

// Adds the temporary rule that the request earns, for d, and returns it.
// Errors as Request.EarnedRule does.
func (m *Manager) AddRuleFor(req *Request, d RuleDuration) (MadeRule, error) {
	rule, err := req.EarnedRule()
	if err != nil {
		return MadeRule{}, err
	}
	return m.addMadeRule(rule, d), nil
}

// Returns the first rule that decides the request: a rule that an approval
// made, then one from the config.
func (m *Manager) CheckRules(info RequestInfo) (RuleMatch, bool) {
	if rule, ok := m.CheckApprovalRules(info); ok {
		return rule.match(), true
	}
	i := slices.IndexFunc(m.configRules, func(r ConfigRule) bool { return r.matches(info) })
	if i < 0 {
		return RuleMatch{}, false
	}
	return m.configRules[i].match(), true
}

// Returns the rule labelled by its name.
func (r ConfigRule) match() RuleMatch { return RuleMatch{r.Rule, r.Name} }

// Returns the rule labelled by its ID.
func (r MadeRule) match() RuleMatch { return RuleMatch{r.Rule, RuleLabel(r.ID)} }

// Returns the first active rule that an approval made and that decides the
// request.
func (m *Manager) CheckApprovalRules(info RequestInfo) (MadeRule, bool) {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	rules := m.activeRules()
	i := slices.IndexFunc(rules, func(r MadeRule) bool { return r.matches(info) })
	if i < 0 {
		return MadeRule{}, false
	}
	return rules[i], true
}

// Drops the expired rules that approvals made and returns the ones still
// active. The caller holds rulesMu, and the result is valid only while it
// does.
func (m *Manager) activeRules() []MadeRule {
	now := time.Now()
	m.madeRules = slices.DeleteFunc(m.madeRules, func(r MadeRule) bool { return !r.ExpiresAt.After(now) })
	return m.madeRules
}

// Returns the active rules that approvals made. Never nil.
func (m *Manager) ListMadeRules() []MadeRule {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	return append([]MadeRule{}, m.activeRules()...)
}

// Returns the rules from the config. Never nil.
func (m *Manager) ListConfigRules() []ConfigRule {
	return append([]ConfigRule{}, m.configRules...)
}

// Adds the temporary rule made from the cancelled request with the given ID,
// for d. A denied or expired request earns none (ADR 0004). Errors with
// ErrNotFound when no cancelled request has that ID, and as AddRuleFor does
// otherwise.
func (m *Manager) AddRuleFromCancelled(id RequestID, d RuleDuration) error {
	entry, ok := m.GetHistoryEntry(id)
	if !ok || entry.Decision.Resolution() != ResolutionCancelled {
		return ErrNotFound
	}
	_, err := m.AddRuleFor(entry.Request, d)
	return err
}

// Removes the rule with the given ID, which an approval made. Errors with
// ErrNotFound when there is none.
func (m *Manager) RemoveRule(id RuleID) error {
	m.rulesMu.Lock()
	i := slices.IndexFunc(m.madeRules, func(r MadeRule) bool { return r.ID == id })
	if i < 0 {
		m.rulesMu.Unlock()
		return ErrNotFound
	}
	removed := m.madeRules[i]
	m.madeRules = slices.Delete(m.madeRules, i, i+1)
	m.rulesMu.Unlock()

	m.notify(func(o Observer) { o.RuleRemoved(removed) })
	slog.Info("rule removed", "rule", removed)
	return nil
}

// Drops the burst rules of the connections of the bus that held the claim.
func (m *Manager) dropBurstRules(claim ClientClaim) {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	m.burstRules = slices.DeleteFunc(m.burstRules, func(b burstRule) bool {
		return b.conn.client == claim.Name && b.conn.claim == claim.gen
	})
}

// The keys that config spells a rule with: a rule's own, and those of the
// rules before ADR 0020, which it reads into the operation and the
// parameters.
type ruleKeys struct {
	plainRule        `yaml:",inline"`
	RequestTypes     []RequestType               `yaml:"request_types,omitempty"`
	Secret           *legacySecret               `yaml:"secret,omitempty"`
	SearchAttributes map[dbus.AttributeName]Glob `yaml:"search_attributes,omitempty"`
}

// Reads an operation of exactly oldGPGSign as oldGPGSign.*, and warns that the
// rule is old.
func (c *ConfigRule) splitGPGSign() {
	for i, g := range c.Operation {
		if g.String() == string(oldGPGSign) {
			c.Operation[i] = MustGlob(string(oldGPGSign) + ".*")
			slog.Warn("rule names the operation gpg.sign, which split into gpg.sign.commit, gpg.sign.tag and gpg.sign.push; read as gpg.sign.* (ADR 0024)", "rule", c.Name)
		}
	}
}

// The operation that ADR 0024 split by the kind of object signed.
const oldGPGSign OperationName = "gpg.sign"

// A ConfigRule without its YAML methods.
type plainRule ConfigRule

// The secret matcher of the rules before ADR 0020.
type legacySecret struct {
	Collection Glob                        `yaml:"collection,omitempty"`
	Label      Glob                        `yaml:"label,omitempty"`
	Attributes map[dbus.AttributeName]Glob `yaml:"attributes,omitempty"`
}

// The operation of each request type that the rules before ADR 0020 named.
var legacyOperations = map[RequestType]OperationName{
	RequestTypeGetSecret: OperationSecretRead,
	RequestTypeUnlock:    OperationSecretUnlock,
	RequestTypeWrite:     OperationSecretWrite,
	RequestTypeDelete:    OperationSecretDelete,
	RequestTypeSearch:    OperationSecretSearch,
}

// Decodes with the caller's decoder, so it still refuses an unknown key. Reads
// a rule written before ADR 0020 or 0024 as today's, and warns that it is old.
// Errors when its old keys meet operation or params, or map to no one operation.
func (c *ConfigRule) UnmarshalYAML(unmarshal func(any) error) error {
	var k ruleKeys
	if err := unmarshal(&k); err != nil {
		return err
	}
	*c = ConfigRule(k.plainRule)
	c.splitGPGSign()
	if k.RequestTypes == nil && k.Secret == nil && k.SearchAttributes == nil {
		return nil
	}
	if c.Operation != nil || c.Params != nil {
		return fmt.Errorf("request_types, secret and search_attributes cannot go with operation and params")
	}
	ops := k.RequestTypes
	switch {
	case ops != nil:
	case k.Secret != nil:
		ops = []RequestType{RequestTypeGetSecret, RequestTypeUnlock, RequestTypeWrite, RequestTypeDelete}
	default:
		ops = []RequestType{RequestTypeSearch}
	}
	for _, t := range ops {
		op, ok := legacyOperations[t]
		if !ok {
			return fmt.Errorf("request_types: %q has no one operation; name its operations under operation", t)
		}
		c.Operation = append(c.Operation, LiteralGlob(string(op)))
	}
	params := map[ParamName]Globs{}
	if s := k.Secret; s != nil {
		for name, g := range map[ParamName]Glob{ParamCollection: s.Collection, ParamLabel: s.Label} {
			if !g.IsZero() {
				params[name] = Globs{g}
			}
		}
		for key, g := range s.Attributes {
			params[AttributeParam(key)] = Globs{g}
		}
	}
	for key, g := range k.SearchAttributes {
		params[AttributeParam(key)] = Globs{g}
	}
	if len(params) > 0 {
		c.Params = params
	}
	slog.Warn("rule uses the keys request_types, secret or search_attributes, which give way to operation and params (ADR 0020)", "rule", c.Name)
	return nil
}
