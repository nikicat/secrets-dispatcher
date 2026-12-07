// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The way a request came in: a bus, the SSH agent socket or a remote. Trust
// rules match on it.
type ClientName string

// Client names the dispatcher gives its own clients. No forwarded bus may take one.
const (
	// The session bus, and the local API socket that the gpg-sign thin client uses.
	ClientLocal ClientName = "local"
	// The SSH agent socket.
	ClientSSHAgent ClientName = "ssh-agent"
	// A request that came over a connection with no unix peer, such as one to the
	// API's TCP listener.
	ClientUnknown ClientName = "unknown"
)

// Returns the client name of the bus forwarded through the given socket, as
// unixsock.Path.Name reads it. Errors when that name is empty or one the
// dispatcher reserves.
func ClientFromSocket(socket unixsock.Path) (ClientName, error) {
	name := ClientName(socket.Name())
	if name == "" {
		return "", fmt.Errorf("socket %s has no client name", socket)
	}
	if slices.Contains([]ClientName{ClientLocal, ClientSSHAgent, ClientUnknown}, name) {
		return "", fmt.Errorf("socket %s takes the reserved client name %q", socket, name)
	}
	return name, nil
}

// A remote's name. It is a slug, since it names the remote's socket files
// (ADR 0011, ADR 0014).
type RemoteName string

// Returns the approval client that every request from the remote is filed
// under (ADR 0011).
func (n RemoteName) Client() ClientName { return ClientName("remote:" + n) }

func (n *RemoteName) UnmarshalText(text []byte) (err error) {
	*n, err = strs.ParseSlug[RemoteName]("remote name", string(text))
	return err
}

// Reports whether anything on this machine describes the sender's process. A
// sender on a forwarded bus has neither a process chain nor a unit.
func (s SenderInfo) hasLocalProcess() bool {
	return len(s.ProcessChain) > 0 || s.SystemdUnit != ""
}

// A trust rule as the manager applies it, with its defaults resolved: Action
// and Client are always set. TrustRuleConfig.Resolve makes one. Rules take
// effect on restart, and they match anywhere in the caller's process chain
// (ADR 0005).
type TrustRule struct {
	Name         string
	Action       RuleAction
	RequestTypes []RequestType
	// Matched against the client the request came through. The session bus
	// is ClientLocal, and ClientFromSocket names a forwarded bus.
	Client  Glob
	Process *ProcessMatcher
	// Matched against the request's payload. Nil matches every payload.
	Payload PayloadMatcher
}

// A trust rule as the config file spells it. An empty Action means
// RuleApprove, and an empty Client matches every client for a deny rule and
// only the session bus for any other.
type TrustRuleConfig TrustRule

var (
	anyClient   = MustGlob("*")
	localClient = MustGlob(string(ClientLocal))
)

// Returns the rule with its defaults resolved.
func (c TrustRuleConfig) Resolve() TrustRule {
	r := TrustRule(c)
	r.Action = cmp.Or(r.Action, RuleApprove)
	if r.Client.IsZero() {
		r.Client = localClient
		if r.Action == RuleDeny {
			r.Client = anyClient
		}
	}
	return r
}

// Returns each rule with its defaults resolved.
func ResolveRules(rules []TrustRuleConfig) []TrustRule {
	out := make([]TrustRule, len(rules))
	for i, c := range rules {
		out[i] = c.Resolve()
	}
	return out
}

// What of a request's payload a trust rule matches: *SecretMatcher,
// SearchMatcher or *HTTPMatcher. Each matches only the request types it
// names.
type PayloadMatcher interface {
	matches(p Payload, action RuleAction) bool
	requestTypes() []RequestType
	// Returns the key that config and the API spell it with.
	key() string
	// Errors when the matcher holds an empty glob.
	validate() error
	// Sets the field of its key.
	setKey(k *trustRuleKeys)
}

// A trust rule as config and the API spell it: the payload matcher under the
// key of its kind.
type trustRuleKeys struct {
	Name             string          `yaml:"name,omitempty" json:"name,omitempty"`
	Action           RuleAction      `yaml:"action,omitempty" json:"action,omitempty"`
	RequestTypes     []RequestType   `yaml:"request_types,omitempty" json:"request_types,omitempty"`
	Client           Glob            `yaml:"client,omitempty" json:"client,omitzero"`
	Process          *ProcessMatcher `yaml:"process,omitempty" json:"process,omitempty"`
	Secret           *SecretMatcher  `yaml:"secret,omitempty" json:"secret,omitempty"`
	SearchAttributes SearchMatcher   `yaml:"search_attributes,omitempty" json:"search_attributes,omitempty"`
	HTTP             *HTTPMatcher    `yaml:"http,omitempty" json:"http,omitempty"`
}

func (r TrustRule) keys() trustRuleKeys {
	k := trustRuleKeys{Name: r.Name, Action: r.Action, RequestTypes: r.RequestTypes, Client: r.Client, Process: r.Process}
	if r.Payload != nil {
		r.Payload.setKey(&k)
	}
	return k
}

// Returns the rule the keys spell. Errors when they set more than one payload
// matcher.
func (k trustRuleKeys) rule() (TrustRule, error) {
	r := TrustRule{Name: k.Name, Action: k.Action, RequestTypes: k.RequestTypes, Client: k.Client, Process: k.Process}
	var set []PayloadMatcher
	if k.Secret != nil {
		set = append(set, k.Secret)
	}
	if len(k.SearchAttributes) > 0 {
		set = append(set, k.SearchAttributes)
	}
	if k.HTTP != nil {
		set = append(set, k.HTTP)
	}
	switch len(set) {
	case 0:
	case 1:
		r.Payload = set[0]
	default:
		return TrustRule{}, errors.New("secret, search_attributes and http match no request together")
	}
	return r, nil
}

// config show --defaults writes resolved rules, and the API sends them.
func (r TrustRule) MarshalYAML() (any, error)    { return r.keys(), nil }
func (r TrustRule) MarshalJSON() ([]byte, error) { return json.Marshal(r.keys()) }

func (c TrustRuleConfig) MarshalYAML() (any, error) { return TrustRule(c).keys(), nil }

// Decodes the keys with the caller's decoder, so that it still refuses an
// unknown key.
func (c *TrustRuleConfig) UnmarshalYAML(unmarshal func(any) error) error {
	var k trustRuleKeys
	if err := unmarshal(&k); err != nil {
		return err
	}
	rule, err := k.rule()
	*c = TrustRuleConfig(rule)
	return err
}

// Checks whether the request satisfies every matcher that r sets (ADR 0005).
func (r *TrustRule) matches(info RequestInfo) bool {
	if len(r.RequestTypes) > 0 && !slices.Contains(r.RequestTypes, info.Type()) {
		return false
	}
	if !r.Client.Matches(string(info.SenderInfo.Client)) {
		return false
	}
	if r.Process != nil && !r.Process.matches(info.SenderInfo) {
		return false
	}
	return r.Payload == nil || r.Payload.matches(info.Payload, r.Action)
}

// The request types a trust rule may name. Signing requests go through
// trusted signers instead.
var ruleRequestTypes = []RequestType{
	RequestTypeGetSecret,
	RequestTypeSearch,
	RequestTypeDelete,
	RequestTypeWrite,
	RequestTypeUnlock,
	RequestTypeHTTP,
}

// The request types whose objects a secret matcher reads.
var secretRequestTypes = []RequestType{
	RequestTypeGetSecret,
	RequestTypeDelete,
	RequestTypeWrite,
	RequestTypeUnlock,
}

// Errors when r names a request type that no trust rule may name, or one that
// its action or its payload matcher does not fit, or when the matcher holds an
// empty glob.
func (r TrustRule) Validate() error {
	if r.Payload != nil {
		for _, rt := range r.RequestTypes {
			if !slices.Contains(r.Payload.requestTypes(), rt) {
				return fmt.Errorf("%s matches no %q request", r.Payload.key(), rt)
			}
		}
		if err := r.Payload.validate(); err != nil {
			return fmt.Errorf("%s: %w", r.Payload.key(), err)
		}
	}
	for _, rt := range r.RequestTypes {
		if !slices.Contains(ruleRequestTypes, rt) {
			return fmt.Errorf("invalid request_type %q", rt)
		}
	}
	if r.Action == RuleIgnore {
		if len(r.RequestTypes) == 0 {
			return fmt.Errorf("action %q requires non-empty request_types", r.Action)
		}
		for _, rt := range r.RequestTypes {
			if rt != RequestTypeWrite {
				return fmt.Errorf("action %q only supports request_types [%q], got %q", r.Action, RequestTypeWrite, rt)
			}
		}
	}
	return nil
}

// A null map value, such as `service:` in YAML, decodes to the zero Glob
// without reaching Glob.UnmarshalText.
func noEmptyGlob(attrs map[string]Glob) error {
	for k, g := range attrs {
		if g.IsZero() {
			return fmt.Errorf("%s: %w", k, errEmptyGlob)
		}
	}
	return nil
}

// The name of a repository's top-level directory, as the gpg thin client
// reports it (ADR 0008).
type RepoName string

// An app whose git signing requests are approved without a prompt (ADR 0005).
// An optional field that is left empty does not narrow the match.
type TrustedSigner struct {
	// The app that starts the commit, such as an editor or a deploy script. It may
	// be anywhere in the requester's process chain, above git (ADR 0005).
	ExePath procutil.Path `yaml:"exe_path" json:"exe_path"`
	// The key stays repo_path, so existing config files still load
	// (TRUST-RULES.md, "Trusted signers").
	RepoName RepoName `yaml:"repo_path,omitempty" json:"repo_path,omitempty"`
	// A prefix that every staged file must have, relative to the repository's
	// top level. A signer with one matches only commits, so a tag or a push
	// certificate gets a prompt (ADR 0008).
	FilePrefix RepoPath `yaml:"file_prefix,omitempty" json:"file_prefix,omitempty"`
}

// Errors when ExePath is empty.
func (s TrustedSigner) Validate() error {
	if s.ExePath == "" {
		return errors.New("exe_path is required")
	}
	return nil
}

func (s TrustedSigner) matches(chain []procutil.Process, repoName RepoName, signed SignedPayload) bool {
	if !chainHasExe(chain, func(exe procutil.Path) bool { return exe == s.ExePath }) {
		return false
	}
	if s.RepoName != "" && repoName != s.RepoName {
		return false
	}
	if s.FilePrefix == "" {
		return true
	}
	return signed.stagedUnder(s.FilePrefix)
}

// Reports whether some process in the chain has an executable that satisfies
// the given predicate.
func chainHasExe(chain []procutil.Process, match func(procutil.Path) bool) bool {
	return slices.ContainsFunc(chain, func(p procutil.Process) bool {
		exe, ok := p.ExePath()
		return ok && match(exe)
	})
}

// What a matching trust rule does with a request (ADR 0005).
type RuleAction string

const (
	RuleApprove RuleAction = "approve"
	// Drops the request silently. TrustRule.Validate allows it only for write
	// requests (ADR 0005).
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

// Checks whether the action withholds the secret. A restrictive rule fires when
// any requested item is in its scope, and a permissive one only when every item
// is (ADR 0005).
func (a RuleAction) Restrictive() bool {
	return a == RuleDeny || a == RuleIgnore
}

// Returns how a request ends when a rule with this action decides it (ADR 0005),
// and the error the request then fails with, or nil when the action approves.
func (a RuleAction) outcome() (Resolution, error) {
	switch a {
	case RuleIgnore:
		return ResolutionIgnored, ErrIgnored
	case RuleDeny:
		return ResolutionDenied, ErrDeniedByRule
	}
	return ResolutionAutoApproved, nil
}

// Selects requests by the processes in the sender's chain. Only Exe and Unit
// are authoritative (ADR 0005). An omitted field constrains nothing, but no
// ProcessMatcher matches a sender without a local process (ADR 0005).
type ProcessMatcher struct {
	// A process anywhere in the chain must have a matching /proc/PID/exe (ADR 0005).
	Exe Glob `yaml:"exe,omitempty" json:"exe,omitzero"`
	// A process anywhere in the chain must have a matching comm. A process sets
	// its own comm, so this field is advisory (ADR 0005).
	Name Glob `yaml:"name,omitempty" json:"name,omitzero"`
	// A process anywhere in the chain must have a command-line argument that
	// matches. A process can rewrite its own argv, so this field is advisory
	// (ADR 0005).
	Args Glob `yaml:"args,omitempty" json:"args,omitzero"`
	// A process anywhere in the chain must have a matching working directory
	// (ADR 0005).
	CWD Glob `yaml:"cwd,omitempty" json:"cwd,omitzero"`
	// The caller's systemd unit must match. systemd resolves the unit, so the
	// caller cannot forge it (ADR 0005).
	Unit Glob `yaml:"unit,omitempty" json:"unit,omitzero"`
}

func (pm *ProcessMatcher) matches(senderInfo SenderInfo) bool {
	if !senderInfo.hasLocalProcess() {
		return false
	}

	chain := senderInfo.ProcessChain
	if !pm.Exe.IsZero() && !chainHasExe(chain, func(exe procutil.Path) bool { return pm.Exe.Matches(string(exe)) }) {
		return false
	}
	if !pm.Name.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		return pm.Name.Matches(string(p.Name))
	}) {
		return false
	}
	if !pm.Args.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		return slices.ContainsFunc(p.Args, pm.Args.Matches)
	}) {
		return false
	}
	if !pm.CWD.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		cwd, ok := p.CWDPath()
		return ok && pm.CWD.Matches(string(cwd))
	}) {
		return false
	}
	if !pm.Unit.IsZero() && !pm.Unit.Matches(string(senderInfo.SystemdUnit)) {
		return false
	}
	return true
}

// Selects requests by the secret items they name. An omitted field constrains
// nothing, and the fields that are set must all match (ADR 0005). It matches
// only get_secret, delete, write and unlock requests.
type SecretMatcher struct {
	// Matches the name of the collection that the item is in, with an alias
	// resolved (ARCHITECTURE.md, "How a request is decided").
	Collection Glob `yaml:"collection,omitempty" json:"collection,omitzero"`
	Label      Glob `yaml:"label,omitempty" json:"label,omitzero"`
	// A missing attribute reads as the empty string.
	Attributes map[string]Glob `yaml:"attributes,omitempty" json:"attributes,omitempty"`
}

func (sm *SecretMatcher) matches(p Payload, action RuleAction) bool {
	sp, ok := p.(secretPayload)
	return ok && sm.matchesObjects(sp.objects(), action)
}

func (*SecretMatcher) requestTypes() []RequestType { return secretRequestTypes }
func (*SecretMatcher) key() string                 { return "secret" }
func (sm *SecretMatcher) setKey(k *trustRuleKeys)  { k.Secret = sm }

func (sm *SecretMatcher) validate() error {
	if err := noEmptyGlob(sm.Attributes); err != nil {
		return fmt.Errorf("attributes: %w", err)
	}
	return nil
}

// Checks whether the items are in the scope that the given action needs
// (ADR 0005). An empty matcher matches any items, and any other matcher never
// matches an empty list.
func (sm *SecretMatcher) matchesObjects(items SecretObjects, action RuleAction) bool {
	if sm.Collection.IsZero() && sm.Label.IsZero() && len(sm.Attributes) == 0 {
		return true
	}
	if action.Restrictive() {
		return slices.ContainsFunc(items, sm.matchesItem)
	}
	return len(items) > 0 && !slices.ContainsFunc(items, func(it SecretObject) bool {
		return !sm.matchesItem(it)
	})
}

func (sm *SecretMatcher) matchesItem(item SecretObject) bool {
	if !sm.Collection.IsZero() && (item.Collection == nil || !sm.Collection.Matches(string(*item.Collection))) {
		return false
	}
	if !sm.Label.IsZero() && !sm.Label.Matches(item.Label) {
		return false
	}
	return attributesMatch(sm.Attributes, item.Attributes)
}

// Selects search requests by the attributes they search for. A missing
// attribute reads as the empty string.
type SearchMatcher map[string]Glob

func (m SearchMatcher) matches(p Payload, _ RuleAction) bool {
	search, ok := p.(SearchPayload)
	return ok && attributesMatch(m, search.Attributes)
}

func (SearchMatcher) requestTypes() []RequestType { return []RequestType{RequestTypeSearch} }
func (SearchMatcher) key() string                 { return "search_attributes" }
func (m SearchMatcher) validate() error           { return noEmptyGlob(m) }
func (m SearchMatcher) setKey(k *trustRuleKeys)   { k.SearchAttributes = m }

func attributesMatch(ruleAttrs map[string]Glob, reqAttrs dbustypes.Attributes) bool {
	for k, v := range ruleAttrs {
		if !v.Matches(reqAttrs[k]) {
			return false
		}
	}
	return true
}

// The sender of a request, which trust rules match against (ADR 0005).
type SenderInfo struct {
	sender.Info
	// The client the request came through.
	Client ClientName
	// True if the request came through the gpg-sign thin client (ADR 0008).
	PeerTrusted bool
	// The claim of the bus the sender is on, which ClientClaim.Sender sets.
	claim claimGen
}
