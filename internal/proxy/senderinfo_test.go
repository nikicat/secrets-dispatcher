package proxy

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

// The resolver walks the real /proc chain of the mocked PID, so a small fixed
// PID could name a real process, such as a test browser in a container.
const absentPID = procutil.AbsentPIDForTest

// Answers sender queries with fixed results.
type mockDBusClient struct {
	pid      procutil.PID
	pidErr   error
	uid      procutil.UID
	uidErr   error
	unitName systemd.Unit
	unitErr  error
}

func (m *mockDBusClient) connectionPID(name sender.UniqueName) (procutil.PID, error) {
	return m.pid, m.pidErr
}

func (m *mockDBusClient) connectionUser(name sender.UniqueName) (procutil.UID, error) {
	return m.uid, m.uidErr
}

func (m *mockDBusClient) unitByPID(pid procutil.PID) (systemd.Unit, error) {
	return m.unitName, m.unitErr
}

// Returns a resolver of a local bus that asks the given client about senders.
func localResolver(client dbusClient) *SenderInfoResolver {
	return &SenderInfoResolver{client: client, scope: localScope{}}
}

func TestSenderInfoResolver_Resolve_AllSuccess(t *testing.T) {
	client := &mockDBusClient{
		pid:      absentPID,
		uid:      1000,
		unitName: "test.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.123")

	assert.Equal(t, new(sender.UniqueName(":1.123")), info.Sender)
	assert.Equal(t, new(absentPID), info.ConnectionPID)
	assert.Equal(t, new(procutil.UID(1000)), info.UID)
	assert.Nil(t, info.Invoker, "no /proc chain, so no invoker")
	assert.Equal(t, systemd.Unit("test.service"), info.SystemdUnit)
}

func TestSenderInfoResolver_Resolve_NoSystemd(t *testing.T) {
	// Simulates remote host without systemd or process not in a unit
	client := &mockDBusClient{
		pid:     absentPID,
		uid:     1000,
		unitErr: errors.New("the PID does not belong to any loaded unit"),
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.123")

	assert.Equal(t, new(sender.UniqueName(":1.123")), info.Sender)
	assert.Equal(t, new(absentPID), info.ConnectionPID)
	assert.Equal(t, new(procutil.UID(1000)), info.UID)
	assert.Empty(t, info.SystemdUnit)
}

func TestSenderInfoResolver_Resolve_PIDFails(t *testing.T) {
	client := &mockDBusClient{
		pidErr:   errors.New("connection not found"),
		uid:      1000,
		unitName: "test.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.123")

	assert.Equal(t, new(sender.UniqueName(":1.123")), info.Sender)
	assert.Nil(t, info.ConnectionPID)
	assert.Equal(t, new(procutil.UID(1000)), info.UID)
	assert.Empty(t, info.SystemdUnit, "unit lookup is skipped without a PID")
}

func TestSenderInfoResolver_Resolve_UIDFails(t *testing.T) {
	client := &mockDBusClient{
		pid:      absentPID,
		uidErr:   errors.New("connection not found"),
		unitName: "test.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.123")

	assert.Equal(t, new(absentPID), info.ConnectionPID)
	assert.Nil(t, info.UID, "an unreported UID stays unknown, not root")
	assert.Equal(t, systemd.Unit("test.service"), info.SystemdUnit)
}

func TestSenderInfoResolver_Resolve_AllFail(t *testing.T) {
	client := &mockDBusClient{
		pidErr:   errors.New("connection not found"),
		uidErr:   errors.New("connection not found"),
		unitName: "test.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.123")

	// Still returns the sender, with nothing else known
	assert.Equal(t, new(sender.UniqueName(":1.123")), info.Sender)
	assert.Nil(t, info.ConnectionPID)
	assert.Nil(t, info.UID, "an unreported UID stays unknown, not root")
	assert.Empty(t, info.SystemdUnit)
}

func TestSenderInfoResolver_Resolve_InvokerResolution(t *testing.T) {
	// Use our own PID so /proc reading works and procutil resolves the invoker.
	selfPID := procutil.PID(os.Getpid())
	client := &mockDBusClient{
		pid:      selfPID,
		uid:      1000,
		unitName: "should-not-be-used.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.42")

	invoker, ok := selfPID.Invoker()
	require.True(t, ok)
	assert.Equal(t, &invoker, info.Invoker)
	assert.Equal(t, new(selfPID), info.ConnectionPID, "the connection's PID stays beside the invoker's")
	assert.Equal(t, systemd.Unit("should-not-be-used.service"), info.SystemdUnit, "SystemdUnit should be resolved from GetUnitByPID")

	assert.NotEmpty(t, info.ProcessChain)
}

func TestSenderInfoResolver_Resolve_FiltersSelfExe(t *testing.T) {
	selfPID := procutil.PID(os.Getpid())
	exe, err := os.Executable()
	require.NoError(t, err)
	selfExe := procutil.Path(exe)
	hasSelf := func(chain []procutil.Process) bool {
		return slices.ContainsFunc(chain, func(p procutil.Process) bool {
			got, ok := p.ExePath()
			return ok && got == selfExe
		})
	}

	client := &mockDBusClient{pid: selfPID, uid: 1000}
	resolver := localResolver(client)

	// A zero ChainReader leaves the test binary in the chain.
	info := resolver.Resolve(":1.99")
	require.True(t, hasSelf(info.ProcessChain), "expected test binary in unfiltered chain")

	// With our own executable known, our binary should be filtered out.
	reader, err := sender.NewChainReader(procutil.ChainToInit)
	require.NoError(t, err)
	resolver.scope = localScope{reader}
	info = resolver.Resolve(":1.99")
	assert.False(t, hasSelf(info.ProcessChain), "self exe %s should have been filtered from chain", selfExe)
}

func TestSenderInfoResolver_Resolve_FallbackToSystemd(t *testing.T) {
	// absentPID has no /proc entry, so the display falls back to the unit from
	// systemd GetUnitByPID.
	client := &mockDBusClient{
		pid:      absentPID,
		uid:      1000,
		unitName: "fallback.service",
	}
	resolver := localResolver(client)

	info := resolver.Resolve(":1.42")

	assert.Nil(t, info.Invoker)
	assert.Equal(t, "fallback.service", info.DisplayName())
	assert.Equal(t, new(absentPID), info.ConnectionPID)
}

// A forwarded PID that also exists here, as this test's own does, must not lend
// its process chain or unit to the request.
func TestSenderInfoResolver_Resolve_Forwarded(t *testing.T) {
	client := &mockDBusClient{pid: procutil.PID(os.Getpid()), uid: 1000, unitName: "local.service"}
	resolver := &SenderInfoResolver{client: client, claim: approval.ClientClaim{Name: "symbiosis"}, scope: forwardedScope{}}

	info := resolver.Resolve(":1.7")

	assert.Equal(t, approval.ClientName("symbiosis"), info.Client)
	assert.Equal(t, new(procutil.PID(os.Getpid())), info.ConnectionPID)
	assert.Equal(t, new(procutil.UID(1000)), info.UID)
	assert.Empty(t, info.ProcessChain)
	assert.Empty(t, info.SystemdUnit)
	assert.Nil(t, info.Invoker)
}
