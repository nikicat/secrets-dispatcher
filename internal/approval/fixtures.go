package approval

// smell: test fixtures in a non-test file ship in the binary. Kept: other
// packages' tests use them, and approval's tests cannot import a package that
// imports approval. Move them out once approval's own tests stop using them.

import (
	"cmp"
	"time"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// Returns the named item in the named collection.
func ItemInCollectionForTest(collection, name string) SecretObject {
	ref := dbustypes.CollectionRef{Name: dbustypes.CollectionName(collection)}
	return SecretObject{Path: ref.ItemPath(name), Collection: &ref.Name}
}

// Returns a payload of the given type that names nothing: no object, key or
// attribute.
func PayloadForTest(t RequestType) Payload {
	return map[RequestType]Payload{
		RequestTypeGetSecret: GetSecretPayload{},
		RequestTypeUnlock:    UnlockPayload{},
		RequestTypeWrite:     WritePayload{},
		RequestTypeDelete:    DeletePayload{},
		RequestTypeSearch:    SearchPayload{},
		RequestTypeSSHSign:   SSHSignPayload{},
		RequestTypeGPGSign:   &GPGSignInfo{},
		RequestTypeHTTP:      HTTPRequestPayload{},
	}[t]
}

// Returns a sender on the session bus whose invoker has the given command name
// and executable. Request.EarnsRule accepts it.
func LocalSenderForTest(comm procutil.ProcessName, exe procutil.Path) SenderInfo {
	const pid = 4242
	return SenderInfo{
		Client:        ClientLocal,
		ConnectionPID: new(procutil.PID(pid)),
		Invoker:       &procutil.Invoker{Name: comm, PID: pid},
		ProcessChain:  []procutil.Process{{Name: comm, PID: pid, Exe: &exe}},
	}
}

// Returns a sender on a remote client's bus, whose invoker has the given
// command name and which has no process chain (ADR 0003).
// Request.EarnsRule rejects it.
func RemoteSenderForTest(comm procutil.ProcessName) SenderInfo {
	return SenderInfo{Client: "laptop", Invoker: &procutil.Invoker{Name: comm}}
}

// Returns the sign info of the given object with the given staged files in the
// given repo, under key ABCD1234.
func SignInfoForTest(repo RepoName, object SignedObject, staged ...RepoPath) *GPGSignInfo {
	info, err := NewGPGSignInfo(object, repo, "ABCD1234", StagedChange{Files: staged})
	if err != nil {
		panic(err)
	}
	return info
}

// Returns the sign info, as SignInfoForTest makes it, of a commit with the
// given message.
func CommitSignInfoForTest(repo RepoName, message string, staged ...RepoPath) *GPGSignInfo {
	object := SignedObject("tree 0\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\n" + message + "\n")
	return SignInfoForTest(repo, object, staged...)
}

// Returns a record of the request, with its text as WithTextForTest makes it.
func RequestForTest(info RequestInfo) *Request { return WithTextForTest(&Request{RequestInfo: info}) }

// Returns the request with the text that the default templates make of its
// payload. A request without a payload gets none.
func WithTextForTest(r *Request) *Request {
	if r.Payload != nil {
		r.Text = r.Payload.text(nil)
	}
	return r
}

// Returns the payload's text as the default templates make it.
func TextForTest(p Payload) Text { return p.text(nil) }

// Returns a gpg_sign request from the given sender to sign a commit in the
// given repo, with the given files staged.
func CommitSignRequestForTest(sender SenderInfo, repo RepoName, staged ...RepoPath) RequestInfo {
	return GPGSignRequest{Sign: CommitSignInfoForTest(repo, "fix", staged...), Sender: sender}.Info()
}

// How long the rules that tests add last.
var RuleDurationForTest = MustParseRuleDuration(2 * time.Minute)

// Returns a manager made from the given config. Unless the config sets its
// own, requests wait 5 minutes, so none expires mid-test, and History keeps
// 100 entries.
func NewManagerForTest(cfg ManagerConfig) *Manager {
	cfg.Timeout = cmp.Or(cfg.Timeout, 5*time.Minute)
	cfg.HistoryMax = cmp.Or(cfg.HistoryMax, 100)
	return NewManager(cfg)
}

// Returns the message of the error that a deny rule with the given name gives.
func DeniedByRuleForTest(rule RuleLabel) string {
	return ruleError(ErrDeniedByRule, rule).Error()
}

// The decisions that the daemon makes without the user or a rule.
var (
	DecisionExpiredForTest     = decisionExpired
	DecisionNoOperationForTest = decisionNoOperation
	DecisionChromeDummyForTest = decisionChromeDummy
	DecisionNoSecretForTest    = decisionNoSecret
)

// Returns the decision that a rule with the given label and action makes.
func RuleDecisionForTest(label RuleLabel, action RuleAction) Decision {
	return RuleMatch{Rule{Action: action}, label}.decide()
}

// Adds the temporary rule made from the given request
// and returns its ID. Panics when the request cannot earn a rule.
func (m *Manager) AddRuleForTest(req *Request) RuleID {
	rule, err := m.AddRuleFor(req, RuleDurationForTest)
	if err != nil {
		panic(err)
	}
	return rule.ID
}

// Adds a pending request that expires after the manager's timeout, and returns
// its ID without waiting, unlike Await.
func (m *Manager) CreateForTest(info RequestInfo) RequestID {
	return m.addPending(info).ID
}

// Adds the rule as if an approval had made it, and returns its ID.
func (m *Manager) AddMadeRuleForTest(rule Rule) RuleID {
	return m.addMadeRule(rule, RuleDurationForTest).ID
}

// Returns the parsed URL. Panics when it does not parse.
func HTTPURLForTest(s string) HTTPURL {
	var u HTTPURL
	if err := u.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return u
}
