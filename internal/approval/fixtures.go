package approval

// smell: test fixtures in a non-test file ship in the binary. Kept: other
// packages' tests use them, and approval's tests cannot import a package that
// imports approval. Move them out once approval's own tests stop using them.

import (
	"cmp"
	"encoding/json"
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
// and executable. Request.AutoApprovable accepts it.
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
// Request.AutoApprovable rejects it.
func RemoteSenderForTest(comm procutil.ProcessName) SenderInfo {
	return SenderInfo{Client: "laptop", Invoker: &procutil.Invoker{Name: comm}}
}

// Returns the sign info of the given object with the given staged files in the
// given repo, under key ABCD1234.
func SignInfoForTest(repo RepoName, object SignedObject, staged ...RepoPath) *GPGSignInfo {
	info, err := NewGPGSignInfo(object, repo, "ABCD1234", ListedFiles(staged))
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

// Returns a gpg_sign request from the given sender to sign a commit in the
// given repo, with the given files staged.
func CommitSignRequestForTest(sender SenderInfo, repo RepoName, staged ...RepoPath) RequestInfo {
	return GPGSignRequest{Sign: CommitSignInfoForTest(repo, "fix", staged...), Sender: sender}.Info()
}

// Returns a manager made from the given config. Unless the config sets its
// own, requests wait 5 minutes, so none expires mid-test, History keeps 100
// entries, and rules last DefaultAutoApproveDuration.
func NewManagerForTest(cfg ManagerConfig) *Manager {
	cfg.Timeout = cmp.Or(cfg.Timeout, 5*time.Minute)
	cfg.HistoryMax = cmp.Or(cfg.HistoryMax, 100)
	cfg.AutoApproveDuration = cmp.Or(cfg.AutoApproveDuration, DefaultAutoApproveDuration)
	return NewManager(cfg)
}

// Returns the message of the error that a deny rule with the given name gives.
func DeniedByRuleForTest(rule RuleLabel) string {
	return ruleError(ErrDeniedByRule, rule).Error()
}

// Returns the decision of res by the decider that the given JSON names. Panics
// when it names none.
func DecisionForTest(res Resolution, by string) Decision {
	var d Decider
	if err := json.Unmarshal([]byte(by), &d); err != nil {
		panic(err)
	}
	return Decision{res, d.decider}
}

// Returns the entry with the given gpg result, as ApproveGPGSign leaves it.
func (e HistoryEntry) WithGPGOutputForTest(res GPGResult) HistoryEntry {
	e.gpgResult = res
	return e
}

// Adds the rule that "approve and auto-approve" makes from the given request
// and returns its ID. Panics when the request cannot earn a rule.
func (m *Manager) AddRuleForTest(req *Request) RuleID {
	rule, err := m.AddAutoApproveRule(req)
	if err != nil {
		panic(err)
	}
	return rule.ID
}

// Adds the rule as if an approval had made it, and returns its ID.
func (m *Manager) AddMadeRuleForTest(rule Rule) RuleID {
	return m.addMadeRule(rule).ID
}

// Returns the parsed URL. Panics when it does not parse.
func HTTPURLForTest(s string) HTTPURL {
	var u HTTPURL
	if err := u.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return u
}
