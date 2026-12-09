package api

import (
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Checks that ApproveAndAddRule on a gpg_sign request approves it with gpg's
// result, failure included, and adds a rule only for a signature.
func TestResolverApproveAndAddRule_GPGSign(t *testing.T) {
	local := approval.LocalSenderForTest("git", "/usr/bin/git")
	tests := []struct {
		name     string
		res      approval.GPGResult
		wantRule bool
	}{
		{"signed", approval.GPGRan{Signature: []byte("SIG")}, true},
		{"gpg failed", approval.GPGRan{Status: []byte("[GNUPG:] ERROR"), ExitCode: 2}, false},
		{"gpg not found", approval.GPGNotRun{Reason: approval.GPGNotFound}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := approval.NewManagerForTest(approval.ManagerConfig{})
			r := NewResolver(mgr, proxy.SlowUpstream{})
			r.GPGRunner = &fakeGPGRunner{res: tt.res}
			id := mgr.Create(approval.CommitSignRequestForTest(local, "repo"))

			require.NoError(t, r.ApproveAndAddRule(id, approval.SurfaceCLI, approval.RuleDurationForTest))

			_, ok := mgr.GetPending(id)
			assert.False(t, ok, "the request is resolved")
			assert.Equal(t, tt.wantRule, len(mgr.ListMadeRules()) == 1)
		})
	}
}

// Checks that a gpg_sign request that Request.EarnsRule rejects is refused
// before gpg runs, and that it stays pending.
func TestResolverApproveAndAddRule_GPGSignWithoutExe(t *testing.T) {
	mgr := approval.NewManagerForTest(approval.ManagerConfig{})
	r := NewResolver(mgr, proxy.SlowUpstream{})
	r.GPGRunner = &fakeGPGRunner{res: approval.GPGRan{Signature: []byte("SIG")}}
	id := mgr.Create(remoteCommitSign())

	require.ErrorIs(t, r.ApproveAndAddRule(id, approval.SurfaceCLI, approval.RuleDurationForTest), approval.ErrEarnsNoRule)

	_, ok := mgr.GetPending(id)
	assert.True(t, ok, "the request stays pending")
	assert.Empty(t, mgr.ListMadeRules())
}

// Returns a commit gpg_sign request from a remote git.
func remoteCommitSign() approval.RequestInfo {
	return approval.CommitSignRequestForTest(approval.RemoteSenderForTest("git"), "repo")
}
