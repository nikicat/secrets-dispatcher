package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEarnedRule_RefusesRequestWithoutExe(t *testing.T) {
	req := &Request{
		ID:         "remote-1",
		Payload:    GetSecretPayload{},
		SenderInfo: RemoteSenderForTest("gh"),
	}

	_, err := req.EarnedRule()
	assert.ErrorIs(t, err, ErrEarnsNoRule)
}

func TestApproveAndAddRule_LeavesRequestWithoutExePending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})

		call := startApproval(context.Background(), mgr, RequestInfo{
			Payload:    GetSecretPayload{},
			SenderInfo: RemoteSenderForTest("gh"),
		})

		id := waitPendingID(t, mgr)

		require.ErrorIs(t, mgr.ApproveAndAddRule(id, SurfaceCLI, RuleDurationForTest), ErrEarnsNoRule)
		_, ok := mgr.GetPending(id)
		require.True(t, ok, "request was resolved, want it still pending")
		assert.Empty(t, mgr.ListMadeRules())

		require.NoError(t, mgr.Decide(id, Approval(SurfaceCLI)))
		_, err := call.wait()
		assert.NoError(t, err, "RequireApproval")
	})
}

func TestAddRuleFromCancelled_OnlyCancelledRequestsEarnARule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})
		end := func(d Decision) RequestID {
			call := startApproval(context.Background(), mgr, RequestInfo{
				Payload:    GetSecretPayload{},
				SenderInfo: ghSender,
			})
			id := waitPendingID(t, mgr)
			require.NoError(t, mgr.Decide(id, d))
			call.wait()
			return id
		}

		denied := end(Denial(SurfaceCLI))
		assert.ErrorIs(t, mgr.AddRuleFromCancelled(denied, RuleDurationForTest), ErrNotFound)
		assert.ErrorIs(t, mgr.AddRuleFromCancelled("unknown", RuleDurationForTest), ErrNotFound)
		assert.Empty(t, mgr.ListMadeRules())

		cancelled := end(DecisionCancelled)
		require.NoError(t, mgr.AddRuleFromCancelled(cancelled, RuleDurationForTest))
		rules := mgr.ListMadeRules()
		require.Len(t, rules, 1)
		assert.Equal(t, Globs{LiteralGlob("secret.read")}, rules[0].Operation)
	})
}

func TestParseRuleDuration_Bounds(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Minute, MaxRuleDuration + time.Second} {
		_, err := ParseRuleDuration(d)
		assert.ErrorIs(t, err, ErrRuleDuration, d)
	}
	mgr := NewManagerForTest(ManagerConfig{})
	req := &Request{Payload: GetSecretPayload{}, SenderInfo: ghSender}
	rule, err := mgr.AddRuleFor(req, MustParseRuleDuration(MaxRuleDuration))
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(MaxRuleDuration), rule.ExpiresAt, time.Second)
}

func TestEarnedRule_MatchesRetry(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Label = "gh:github.com"
	item.Attributes = dbus.Attributes{"service": "gh:github.com"}
	req := &Request{
		ID:         "req-1",
		Payload:    WritePayload{Object: item},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	// A retry with the same invoker, type, collection and attributes matches.
	retry := ItemInCollectionForTest("default", "i99")
	retry.Attributes = dbus.Attributes{"service": "gh:github.com", "extra": "val"}
	_, ok := mgr.CheckApprovalRules(RequestInfo{
		Payload:    WritePayload{Object: retry},
		SenderInfo: ghSender,
	})
	assert.True(t, ok, "expected temporary rule to match retry request")
}

// A process that sets its comm to a trusted app's name but runs another binary
// is not approved by a rule.
func TestEarnedRule_CommSpoofDoesNotMatch(t *testing.T) {
	tests := []struct {
		name    string
		payload Payload
		comm    procutil.ProcessName
		exe     procutil.Path
	}{
		{
			name:    "get_secret",
			payload: GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("login", "github-token")}},
			comm:    "node",
			exe:     "/usr/bin/node",
		},
		{name: "gpg_sign", payload: CommitSignInfoForTest("repo", "fix"), comm: "git", exe: "/usr/bin/git"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := NewManagerForTest(ManagerConfig{})
			genuine := RequestInfo{Payload: tt.payload, SenderInfo: LocalSenderForTest(tt.comm, tt.exe)}
			// The user chose "always allow" for the real binary.
			mgr.AddRuleForTest(&Request{RequestInfo: genuine})

			// Malware sets its comm to the trusted name but runs /tmp/malware.
			spoofed := genuine
			spoofed.SenderInfo = LocalSenderForTest(tt.comm, "/tmp/malware")
			_, ok := mgr.CheckApprovalRules(spoofed)
			assert.False(t, ok, "comm-spoofed caller with a different exe must not match the temporary rule")

			_, ok = mgr.CheckApprovalRules(genuine)
			assert.True(t, ok, "the genuine invoker exe should still match")
		})
	}
}

func TestEarnedRule_DifferentInvokerNoMatch(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	_, ok := mgr.CheckApprovalRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
		SenderInfo: LocalSenderForTest("seahorse", "/usr/bin/seahorse"),
	})
	assert.False(t, ok, "expected no match for different invoker")
}

func TestEarnedRule_Expiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})

		req := &Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		}
		_, err := mgr.AddRuleFor(req, MustParseRuleDuration(50*time.Millisecond))
		require.NoError(t, err)

		time.Sleep(60 * time.Millisecond)

		_, ok := mgr.CheckApprovalRules(RequestInfo{
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		})
		require.False(t, ok, "expected expired rule not to match")

		assert.Empty(t, mgr.ListMadeRules(), "expected expired rules to be cleaned up")
	})
}

func TestEarnedRule_IntegrationWithRequireApproval(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Attributes = dbus.Attributes{"service": "gh:github.com"}
	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{Objects: SecretObjects{item}},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	retry := ItemInCollectionForTest("default", "i99")
	retry.Attributes = item.Attributes
	_, err := mgr.RequireApproval(context.Background(), RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{retry}},
		SenderInfo: ghSender,
	})
	assert.NoError(t, err, "expected approval by the temporary rule")
}

func TestEarnedRule_ListAndRemove(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{},
		SenderInfo: ghSender,
	}
	ruleID := mgr.AddRuleForTest(req)

	require.Len(t, mgr.ListMadeRules(), 1)

	require.NoError(t, mgr.RemoveRule(ruleID))

	assert.Empty(t, mgr.ListMadeRules(), "rules after removal")
}

func TestEarnedRule_AttributeSubsetMatch(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Attributes = dbus.Attributes{"service": "gh:github.com"}
	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{Objects: SecretObjects{item}},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	// A request with more attributes than the rule names still matches.
	superset := ItemInCollectionForTest("default", "i2")
	superset.Attributes = dbus.Attributes{"service": "gh:github.com", "user": "alice"}
	_, ok := mgr.CheckApprovalRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{superset}},
		SenderInfo: ghSender,
	})
	assert.True(t, ok, "expected subset attribute match")

	// A request with a different attribute value does not match.
	other := ItemInCollectionForTest("default", "i2")
	other.Attributes = dbus.Attributes{"service": "other:example.com"}
	_, ok = mgr.CheckApprovalRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{other}},
		SenderInfo: ghSender,
	})
	assert.False(t, ok, "expected no match for different attribute value")
}

func TestEarnedRule_AttributeValuesAreLiteral(t *testing.T) {
	serviceItem := func(service string) SecretObject {
		item := ItemInCollectionForTest("default", "i1")
		item.Attributes = dbus.Attributes{"service": service}
		return item
	}
	covers := func(made, asked string) bool {
		mgr := NewManagerForTest(ManagerConfig{})
		mgr.AddRuleForTest(&Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{serviceItem(made)}},
			SenderInfo: ghSender,
		})
		_, ok := mgr.CheckApprovalRules(RequestInfo{
			Payload:    GetSecretPayload{Objects: SecretObjects{serviceItem(asked)}},
			SenderInfo: ghSender,
		})
		return ok
	}

	assert.False(t, covers("*", "other"), "a rule made from the value * covers another value")
	assert.False(t, covers("a*", "abc"), "a rule made from the value a* covers another value")
	assert.False(t, covers("[ab]", "a"), "a rule made from the value [ab] covers another value")
	assert.True(t, covers("*", "*"), "a rule made from the value * does not cover itself")
	assert.True(t, covers(`a\b`, `a\b`), "a rule made from a value with a backslash does not cover itself")
	assert.True(t, covers("[a", "[a"), "a rule made from a malformed class does not cover itself")
}

func TestEarnedRule_DedupRefreshesExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})

		req := &Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		}

		id1 := mgr.AddRuleForTest(req)

		rules := mgr.ListMadeRules()
		require.Len(t, rules, 1)
		expiry1 := rules[0].ExpiresAt

		time.Sleep(10 * time.Millisecond)
		id2 := mgr.AddRuleForTest(req)

		assert.Equal(t, id1, id2, "expected same rule ID")

		rules = mgr.ListMadeRules()
		require.Len(t, rules, 1, "rules after dedup")
		assert.True(t, rules[0].ExpiresAt.After(expiry1), "expected expiry to be refreshed")
	})
}

func TestEarnedRule_DedupNeverShortensExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})
		req := &Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		}

		long, err := mgr.AddRuleFor(req, MustParseRuleDuration(8*time.Hour))
		require.NoError(t, err)
		logs := testutil.CaptureLogs(t, slog.LevelInfo)
		short, err := mgr.AddRuleFor(req, MustParseRuleDuration(time.Minute))
		require.NoError(t, err)
		assert.Empty(t, logs.Records("rule refreshed", nil), "a shorter grant reported a refresh")

		assert.Equal(t, long.ID, short.ID, "expected same rule ID")
		assert.Equal(t, long.ExpiresAt, short.ExpiresAt, "a shorter grant shortened the rule")
		assert.Equal(t, long.ExpiresAt, mgr.ListMadeRules()[0].ExpiresAt, "a shorter grant shortened the rule")
	})
}

func TestEarnedRule_DifferentAttributesNotDeduped(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item1 := ItemInCollectionForTest("default", "i1")
	item1.Attributes = dbus.Attributes{"service": "gh:github.com", "username": "nikicat"}
	req1 := &Request{
		ID:         "req-1",
		Payload:    WritePayload{Object: item1},
		SenderInfo: ghSender,
	}
	item2 := ItemInCollectionForTest("default", "i2")
	item2.Attributes = dbus.Attributes{"service": "gh:github.com", "username": ""}
	req2 := &Request{
		ID:         "req-2",
		Payload:    WritePayload{Object: item2},
		SenderInfo: ghSender,
	}

	id1 := mgr.AddRuleForTest(req1)
	id2 := mgr.AddRuleForTest(req2)

	assert.NotEqual(t, id1, id2, "expected different rule IDs for different attributes")
	assert.Len(t, mgr.ListMadeRules(), 2)
}

// Attribute maps of the same size but different keys make different rules,
// even when the missing key of one would read as the other's empty value.
func TestEarnedRule_DifferentAttributeKeysNotDeduped(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	writeRequest := func(id RequestID, attrs dbus.Attributes) *Request {
		item := ItemInCollectionForTest("default", string(id))
		item.Attributes = attrs
		return &Request{
			ID:         id,
			Payload:    WritePayload{Object: item},
			SenderInfo: ghSender,
		}
	}
	mgr.AddRuleForTest(writeRequest("i1", dbus.Attributes{"a": ""}))
	mgr.AddRuleForTest(writeRequest("i2", dbus.Attributes{"b": "x"}))
	assert.Len(t, mgr.ListMadeRules(), 2)
}

// AddRuleFor refreshing a rule and CheckApprovalRules share the rule
// list without a race. Run with -race.
func TestEarnedRule_RefreshRacesCheck(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			mgr.AddRuleForTest(req)
		}
	})
	wg.Go(func() {
		for range 200 {
			mgr.CheckApprovalRules(RequestInfo{Payload: GetSecretPayload{}, SenderInfo: ghSender})
		}
	})
	wg.Wait()
}

// A rule that an approval made goes on the wire with its ID, its expiry, and
// the client, invoker, operation and parameters that it matches, and its log
// record names it by its ID.
func TestEarnedRule_JSONAndLog(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	item := ItemInCollectionForTest("login", "i1")
	item.Attributes = dbus.Attributes{"service": "gh"}
	rule, err := mgr.AddRuleFor(&Request{Payload: GetSecretPayload{Objects: SecretObjects{item}}, SenderInfo: ghSender}, RuleDurationForTest)
	require.NoError(t, err)

	data, err := json.Marshal(rule)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"id": "`+string(rule.ID)+`", "action": "approve", "client": ["local"],
		"process": {"invoker": "/usr/bin/gh"},
		"operation": ["secret.read"],
		"params": {"collection": ["login"], "attributes.service": ["gh"]},
		"expires_at": "`+rule.ExpiresAt.Format(time.RFC3339Nano)+`"
	}`, string(data))

	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "rule", rule)
	assert.Contains(t, log.String(), "rule.rule="+string(rule.ID))
}

// A rule made from a search covers later searches for at least its attributes.
func TestEarnedRule_SearchCoversSameAttributes(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	search := func(attrs dbus.Attributes) RequestInfo {
		return RequestInfo{Payload: SearchPayload{Attributes: attrs}, SenderInfo: ghSender}
	}
	mgr.AddRuleForTest(&Request{RequestInfo: search(dbus.Attributes{"service": "gh"})})

	_, ok := mgr.CheckApprovalRules(search(dbus.Attributes{"service": "gh"}))
	assert.True(t, ok, "the same search")
	_, ok = mgr.CheckApprovalRules(search(dbus.Attributes{"service": "gh", "user": "me"}))
	assert.True(t, ok, "a narrower search")
	_, ok = mgr.CheckApprovalRules(search(nil))
	assert.False(t, ok, "a search for everything")
}

// A rule made from an ssh_sign request covers only the same key for the same
// host.
func TestEarnedRule_SSHSignCoversKeyAndHost(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	sign := func(fingerprint, host string) RequestInfo {
		return RequestInfo{Payload: SSHSignPayload{Fingerprint: fingerprint, Destination: host}, SenderInfo: ghSender}
	}
	mgr.AddRuleForTest(&Request{RequestInfo: sign("SHA256:a", "github.com")})

	_, ok := mgr.CheckApprovalRules(sign("SHA256:a", "github.com"))
	assert.True(t, ok, "the same key and host")
	_, ok = mgr.CheckApprovalRules(sign("SHA256:b", "github.com"))
	assert.False(t, ok, "another key")
	_, ok = mgr.CheckApprovalRules(sign("SHA256:a", "evil.example"))
	assert.False(t, ok, "another host")
	_, ok = mgr.CheckApprovalRules(sign("SHA256:a", ""))
	assert.False(t, ok, "an unknown host")
}

// A rule made from an http_request request covers the same operation with
// the same path parameters.
func TestEarnedRule_HTTPCoversOperationAndParams(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	call := func(op OperationName, owner string) RequestInfo {
		return RequestInfo{Payload: HTTPRequestPayload{Op: op, Parameters: Params{{Name: "owner", Values: []string{owner}}}}, SenderInfo: ghSender}
	}
	mgr.AddRuleForTest(&Request{RequestInfo: call("github.repos.get", "alice")})

	_, ok := mgr.CheckApprovalRules(call("github.repos.get", "alice"))
	assert.True(t, ok)
	_, ok = mgr.CheckApprovalRules(call("github.repos.get", "bob"))
	assert.False(t, ok, "another owner")
	_, ok = mgr.CheckApprovalRules(call("github.repos.delete", "alice"))
	assert.False(t, ok, "another operation")
}

func TestRuleValidate(t *testing.T) {
	ops := func(names ...string) Globs {
		gs := make(Globs, len(names))
		for i, n := range names {
			gs[i] = MustGlob(n)
		}
		return gs
	}
	tests := []struct {
		name    string
		rule    ConfigRule
		wantErr string
	}{
		{name: "approve every operation", rule: ConfigRule{Action: RuleApprove}.Resolve()},
		{name: "no action", rule: ConfigRule{}.Resolve(), wantErr: "action: required"},
		{name: "deny a search", rule: ConfigRule{Action: RuleDeny, Operation: ops("secret.search")}.Resolve()},
		{name: "ignore a write", rule: ConfigRule{Action: RuleIgnore, Operation: ops("secret.write")}.Resolve()},
		{name: "ignore every operation", rule: ConfigRule{Action: RuleIgnore}.Resolve(), wantErr: `requires operation "secret.write"`},
		{name: "ignore a delete", rule: ConfigRule{Action: RuleIgnore, Operation: ops("secret.write", "secret.delete")}.Resolve(), wantErr: `requires operation "secret.write"`},
		{name: "empty operation glob", rule: ConfigRule{Action: RuleApprove, Operation: Globs{{}}}.Resolve(), wantErr: "operation: empty glob"},
		{name: "empty client glob", rule: ConfigRule{Action: RuleApprove, Client: Globs{{}}}.Resolve(), wantErr: "client: empty glob"},
		{name: "empty param glob", rule: ConfigRule{Action: RuleApprove, Params: map[ParamName]Globs{"attributes.service": {{}}}}.Resolve(), wantErr: "params: attributes.service: empty glob"},
		{name: "param without globs", rule: ConfigRule{Action: RuleApprove, Params: map[ParamName]Globs{"owner": {}}}.Resolve(), wantErr: "params: owner: empty glob"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}
