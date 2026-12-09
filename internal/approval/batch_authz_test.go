package approval

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A temporary rule scoped to one collection does not cover a batch that
// also reads another collection.
func TestBatchGetSecrets_ApprovalDoesNotCoverForeignItem(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	sender := LocalSenderForTest("someapp", "/usr/bin/someapp")

	// The user added a temporary rule for a read scoped to the "public" collection.
	mgr.AddRuleForTest(&Request{
		Payload:    GetSecretPayload{Objects: SecretObjects{ItemInCollectionForTest("public", "x")}},
		SenderInfo: sender,
	})

	// A batch whose first item is the benign one, second item is sensitive.
	batch := SecretObjects{
		ItemInCollectionForTest("public", "x"),
		ItemInCollectionForTest("login", "github-token"),
	}
	_, ok := mgr.CheckApprovalRules(RequestInfo{Payload: GetSecretPayload{Objects: batch}, SenderInfo: sender})
	assert.False(t, ok, "a temporary rule scoped to 'public' must not cover a batch that also reads 'login'")

	// A batch fully inside the approved collection is still covered.
	inScope := SecretObjects{
		ItemInCollectionForTest("public", "x"),
		ItemInCollectionForTest("public", "y"),
	}
	_, ok = mgr.CheckApprovalRules(RequestInfo{Payload: GetSecretPayload{Objects: inScope}, SenderInfo: sender})
	assert.True(t, ok, "a temporary rule scoped to 'public' should still cover an all-'public' batch")
}

// A deny rule fires when any item of the batch is in its scope, even behind a
// benign first item (ADR 0005).
func TestBatchGetSecrets_DenyRuleFiresOnAnyItem(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{Rules: ResolveRules([]ConfigRule{{
		Name:   "deny-login",
		Action: RuleDeny,
		Params: map[ParamName]Globs{ParamCollection: {MustGlob("login")}},
	}})})

	batch := SecretObjects{
		ItemInCollectionForTest("public", "x"),
		ItemInCollectionForTest("login", "github-token"),
	}
	rule, ok := mgr.CheckRules(RequestInfo{Payload: GetSecretPayload{Objects: batch}, SenderInfo: SenderInfo{Client: ClientLocal}})
	require.True(t, ok, "deny rule scoped to 'login' must fire on a batch containing a 'login' item")
	assert.Equal(t, RuleLabel("deny-login"), rule.Label)
}

// An approve rule fires only when every item of the batch is in its scope
// (ADR 0005).
func TestBatchGetSecrets_ApproveRuleRequiresEveryItem(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{Rules: ResolveRules([]ConfigRule{{
		Name:   "approve-public",
		Action: RuleApprove,
		Params: map[ParamName]Globs{ParamCollection: {MustGlob("public")}},
	}})})

	mixed := SecretObjects{
		ItemInCollectionForTest("public", "x"),
		ItemInCollectionForTest("login", "github-token"),
	}
	_, ok := mgr.CheckRules(RequestInfo{Payload: GetSecretPayload{Objects: mixed}, SenderInfo: SenderInfo{Client: ClientLocal}})
	assert.False(t, ok, "approve rule scoped to 'public' must not cover a batch that also reads 'login'")

	allPublic := SecretObjects{
		ItemInCollectionForTest("public", "x"),
		ItemInCollectionForTest("public", "y"),
	}
	rule, ok := mgr.CheckRules(RequestInfo{Payload: GetSecretPayload{Objects: allPublic}, SenderInfo: SenderInfo{Client: ClientLocal}})
	require.True(t, ok, "approve rule scoped to 'public' should cover an all-'public' batch")
	assert.Equal(t, RuleLabel("approve-public"), rule.Label)
}
