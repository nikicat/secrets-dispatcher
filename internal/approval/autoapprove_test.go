package approval

import (
	"bytes"
	"context"
	"encoding/json"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Returns the auto-approve scope of the given request, failing the test when
// Request.AutoApprovable rejects it.
func mustScope(t *testing.T, req *Request) AutoApproveScope {
	t.Helper()
	scope, err := req.AutoApproveScope()
	require.NoError(t, err, "AutoApproveScope")
	return scope
}

func TestRequestAutoApproveScope_RefusesRequestWithoutExe(t *testing.T) {
	req := &Request{
		ID:         "remote-1",
		Payload:    GetSecretPayload{},
		SenderInfo: RemoteSenderForTest("gh"),
	}

	_, err := req.AutoApproveScope()
	assert.ErrorIs(t, err, ErrNotAutoApprovable)
}

func TestApproveAndAutoApprove_LeavesRequestWithoutExePending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})

		call := startApproval(context.Background(), mgr, RequestInfo{
			Payload:    GetSecretPayload{},
			SenderInfo: RemoteSenderForTest("gh"),
		})

		id := waitPendingID(t, mgr)

		require.ErrorIs(t, mgr.ApproveAndAutoApprove(id), ErrNotAutoApprovable)
		_, ok := mgr.GetPending(id)
		require.True(t, ok, "request was resolved, want it still pending")
		assert.Empty(t, mgr.ListAutoApproveRules())

		require.NoError(t, mgr.Approve(id))
		_, err := call.wait()
		assert.NoError(t, err, "RequireApproval")
	})
}

func TestAddRuleFromCancelled_OnlyCancelledRequestsEarnARule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})
		end := func(resolve func(RequestID) error) RequestID {
			call := startApproval(context.Background(), mgr, RequestInfo{
				Payload:    GetSecretPayload{},
				SenderInfo: ghSender,
			})
			id := waitPendingID(t, mgr)
			require.NoError(t, resolve(id))
			call.wait()
			return id
		}

		denied := end(mgr.Deny)
		assert.ErrorIs(t, mgr.AddRuleFromCancelled(denied), ErrNotFound)
		assert.ErrorIs(t, mgr.AddRuleFromCancelled("unknown"), ErrNotFound)
		assert.Empty(t, mgr.ListAutoApproveRules())

		cancelled := end(mgr.Cancel)
		require.NoError(t, mgr.AddRuleFromCancelled(cancelled))
		rules := mgr.ListAutoApproveRules()
		require.Len(t, rules, 1)
		assert.Equal(t, RequestTypeGetSecret, rules[0].RequestType)
	})
}

func TestAutoApproveRule_MatchesRetry(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Label = "gh:github.com"
	item.Attributes = map[string]string{"service": "gh:github.com"}
	req := &Request{
		ID:         "req-1",
		Payload:    WritePayload{Object: item},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	// A retry with the same invoker, type, collection and attributes matches.
	retry := ItemInCollectionForTest("default", "i99")
	retry.Attributes = map[string]string{"service": "gh:github.com", "extra": "val"}
	_, ok := mgr.CheckAutoApproveRules(RequestInfo{
		Payload:    WritePayload{Object: retry},
		SenderInfo: ghSender,
	})
	assert.True(t, ok, "expected auto-approve rule to match retry request")
}

// A process that sets its comm to a trusted app's name but runs another binary
// is not auto-approved.
func TestAutoApproveRule_CommSpoofDoesNotMatch(t *testing.T) {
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
			_, ok := mgr.CheckAutoApproveRules(spoofed)
			assert.False(t, ok, "comm-spoofed caller with a different exe must not match the auto-approve rule")

			_, ok = mgr.CheckAutoApproveRules(genuine)
			assert.True(t, ok, "the genuine invoker exe should still match")
		})
	}
}

func TestAutoApproveRule_DifferentInvokerNoMatch(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	_, ok := mgr.CheckAutoApproveRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
		SenderInfo: LocalSenderForTest("seahorse", "/usr/bin/seahorse"),
	})
	assert.False(t, ok, "expected no match for different invoker")
}

func TestAutoApproveRule_Expiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{AutoApproveDuration: 50 * time.Millisecond})

		req := &Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		}
		mgr.AddRuleForTest(req)

		time.Sleep(60 * time.Millisecond)

		_, ok := mgr.CheckAutoApproveRules(RequestInfo{
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		})
		require.False(t, ok, "expected expired rule not to match")

		assert.Empty(t, mgr.ListAutoApproveRules(), "expected expired rules to be cleaned up")
	})
}

func TestAutoApproveRule_IntegrationWithRequireApproval(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Attributes = map[string]string{"service": "gh:github.com"}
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
	assert.NoError(t, err, "expected auto-approved")
}

func TestAutoApproveRule_ListAndRemove(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{},
		SenderInfo: ghSender,
	}
	ruleID := mgr.AddRuleForTest(req)

	require.Len(t, mgr.ListAutoApproveRules(), 1)

	require.NoError(t, mgr.RemoveAutoApproveRule(ruleID))

	assert.Empty(t, mgr.ListAutoApproveRules(), "rules after removal")
}

func TestAutoApproveRule_AttributeSubsetMatch(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item := ItemInCollectionForTest("default", "i1")
	item.Attributes = map[string]string{"service": "gh:github.com"}
	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{Objects: SecretObjects{item}},
		SenderInfo: ghSender,
	}
	mgr.AddRuleForTest(req)

	// A request with more attributes than the rule names still matches.
	superset := ItemInCollectionForTest("default", "i2")
	superset.Attributes = map[string]string{"service": "gh:github.com", "user": "alice"}
	_, ok := mgr.CheckAutoApproveRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{superset}},
		SenderInfo: ghSender,
	})
	assert.True(t, ok, "expected subset attribute match")

	// A request with a different attribute value does not match.
	other := ItemInCollectionForTest("default", "i2")
	other.Attributes = map[string]string{"service": "other:example.com"}
	_, ok = mgr.CheckAutoApproveRules(RequestInfo{
		Payload:    GetSecretPayload{Objects: SecretObjects{other}},
		SenderInfo: ghSender,
	})
	assert.False(t, ok, "expected no match for different attribute value")
}

func TestAutoApproveRule_AttributeValuesAreLiteral(t *testing.T) {
	serviceItem := func(service string) SecretObject {
		item := ItemInCollectionForTest("default", "i1")
		item.Attributes = map[string]string{"service": service}
		return item
	}
	covers := func(made, asked string) bool {
		mgr := NewManagerForTest(ManagerConfig{})
		mgr.AddRuleForTest(&Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{serviceItem(made)}},
			SenderInfo: ghSender,
		})
		_, ok := mgr.CheckAutoApproveRules(RequestInfo{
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

func TestAutoApproveRule_DedupRefreshesExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{})

		req := &Request{
			ID:         "req-1",
			Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("default", "i1")}},
			SenderInfo: ghSender,
		}

		id1 := mgr.AddRuleForTest(req)

		rules := mgr.ListAutoApproveRules()
		require.Len(t, rules, 1)
		expiry1 := rules[0].ExpiresAt

		time.Sleep(10 * time.Millisecond)
		id2 := mgr.AddRuleForTest(req)

		assert.Equal(t, id1, id2, "expected same rule ID")

		rules = mgr.ListAutoApproveRules()
		require.Len(t, rules, 1, "rules after dedup")
		assert.True(t, rules[0].ExpiresAt.After(expiry1), "expected expiry to be refreshed")
	})
}

func TestAutoApproveRule_DifferentAttributesNotDeduped(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	item1 := ItemInCollectionForTest("default", "i1")
	item1.Attributes = map[string]string{"service": "gh:github.com", "username": "nikicat"}
	req1 := &Request{
		ID:         "req-1",
		Payload:    WritePayload{Object: item1},
		SenderInfo: ghSender,
	}
	item2 := ItemInCollectionForTest("default", "i2")
	item2.Attributes = map[string]string{"service": "gh:github.com", "username": ""}
	req2 := &Request{
		ID:         "req-2",
		Payload:    WritePayload{Object: item2},
		SenderInfo: ghSender,
	}

	id1 := mgr.AddRuleForTest(req1)
	id2 := mgr.AddRuleForTest(req2)

	assert.NotEqual(t, id1, id2, "expected different rule IDs for different attributes")
	assert.Len(t, mgr.ListAutoApproveRules(), 2)
}

// Attribute maps of the same size but different keys are different scopes,
// even when the missing key of one would read as the other's empty value.
func TestAutoApproveRule_DifferentAttributeKeysNotDeduped(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	writeRequest := func(id RequestID, attrs map[string]string) *Request {
		item := ItemInCollectionForTest("default", string(id))
		item.Attributes = attrs
		return &Request{
			ID:         id,
			Payload:    WritePayload{Object: item},
			SenderInfo: ghSender,
		}
	}
	scope1 := mustScope(t, writeRequest("i1", map[string]string{"a": ""}))
	scope2 := mustScope(t, writeRequest("i2", map[string]string{"b": "x"}))

	assert.False(t, scope1.Equal(scope2), "scopes with attributes {a: \"\"} and {b: x} are equal")
	mgr.AddAutoApproveRule(scope1, "gh")
	mgr.AddAutoApproveRule(scope2, "gh")
	assert.Len(t, mgr.ListAutoApproveRules(), 2)
}

// AddAutoApproveRule refreshing a rule and CheckAutoApproveRules share the
// rule list without a race. Run with -race.
func TestAutoApproveRule_RefreshRacesCheck(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	req := &Request{
		ID:         "req-1",
		Payload:    GetSecretPayload{},
		SenderInfo: ghSender,
	}
	scope := mustScope(t, req)
	mgr.AddAutoApproveRule(scope, "gh")

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			mgr.AddAutoApproveRule(scope, "gh")
		}
	})
	wg.Go(func() {
		for range 200 {
			mgr.CheckAutoApproveRules(RequestInfo{Payload: GetSecretPayload{}, SenderInfo: ghSender})
		}
	})
	wg.Wait()
}

// A rule for any collection leaves the collection key out of its JSON and its
// log record, and both scopes survive a JSON round trip.
func TestCollectionScope_JSONAndLog(t *testing.T) {
	for _, scope := range []CollectionScope{AnyCollection, OnlyCollection("login")} {
		rule := AutoApproveRule{ID: "r", InvokerExe: "/usr/bin/gh", RequestType: RequestTypeGetSecret, Payload: SecretScope{Collection: scope}}
		data, err := json.Marshal(rule)
		require.NoError(t, err)
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(&log, nil)).Info("rule", "rule", rule)
		if scope == AnyCollection {
			assert.NotContains(t, string(data), "collection")
			assert.NotContains(t, log.String(), "collection")
		} else {
			assert.Contains(t, string(data), `"collection":"login"`)
			assert.Contains(t, log.String(), "rule.scope.collection=login")
		}
		var got struct {
			Payload SecretScope `json:"data"`
		}
		require.NoError(t, json.Unmarshal(data, &got))
		assert.Equal(t, scope, got.Payload.Collection)
	}
}

// A rule made from a search covers later searches for at least its attributes.
func TestAutoApproveRule_SearchCoversSameAttributes(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	search := func(attrs dbustypes.Attributes) RequestInfo {
		return RequestInfo{Payload: SearchPayload{Attributes: attrs}, SenderInfo: ghSender}
	}
	mgr.AddRuleForTest(&Request{RequestInfo: search(dbustypes.Attributes{"service": "gh"})})

	_, ok := mgr.CheckAutoApproveRules(search(dbustypes.Attributes{"service": "gh"}))
	assert.True(t, ok, "the same search")
	_, ok = mgr.CheckAutoApproveRules(search(dbustypes.Attributes{"service": "gh", "user": "me"}))
	assert.True(t, ok, "a narrower search")
	_, ok = mgr.CheckAutoApproveRules(search(nil))
	assert.False(t, ok, "a search for everything")
}

// A rule made from an ssh_sign request covers only the same key for the same
// host.
func TestAutoApproveRule_SSHSignCoversKeyAndHost(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})
	sign := func(fingerprint, host string) RequestInfo {
		return RequestInfo{Payload: SSHSignPayload{Fingerprint: fingerprint, Destination: host}, SenderInfo: ghSender}
	}
	mgr.AddRuleForTest(&Request{RequestInfo: sign("SHA256:a", "github.com")})

	_, ok := mgr.CheckAutoApproveRules(sign("SHA256:a", "github.com"))
	assert.True(t, ok, "the same key and host")
	_, ok = mgr.CheckAutoApproveRules(sign("SHA256:b", "github.com"))
	assert.False(t, ok, "another key")
	_, ok = mgr.CheckAutoApproveRules(sign("SHA256:a", "evil.example"))
	assert.False(t, ok, "another host")
	_, ok = mgr.CheckAutoApproveRules(sign("SHA256:a", ""))
	assert.False(t, ok, "an unknown host")
}

// A rule made from an http_request request covers the same method, host and
// path, with any query, port or body.
func TestHTTPScopeCoversMethodHostAndPath(t *testing.T) {
	scope := HTTPRequestPayload{Method: "GET", URL: HTTPURLForTest("https://api.github.com/user")}.autoApproveScope()
	assert.True(t, scope.covers(HTTPRequestPayload{Method: "GET", URL: HTTPURLForTest("https://api.github.com:443/user?x=1"), Body: []byte(`{}`)}))
	assert.False(t, scope.covers(HTTPRequestPayload{Method: "POST", URL: HTTPURLForTest("https://api.github.com/user")}), "another method")
	assert.False(t, scope.covers(HTTPRequestPayload{Method: "GET", URL: HTTPURLForTest("https://api.github.com/users")}), "another path")
}
