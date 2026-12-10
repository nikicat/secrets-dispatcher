package approval

import (
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Returns a valid gpg_sign request with an empty sender.
func sampleGPGSignRequest() RequestInfo {
	return CommitSignRequestForTest(SenderInfo{}, "myrepo", "main.go")
}

// Returns the first event of the given kind in the slice, or nil.
func findEvent(events []testEvent, et eventKind) *testEvent {
	for i := range events {
		if events[i].Type == et {
			return &events[i]
		}
	}
	return nil
}

// A valid request gets an ID, is listed as pending, and tells observers it
// was created.
func TestCreate_GPGSign_ValidInfo(t *testing.T) {
	mgr, obs := newObservedManager(ManagerConfig{})

	id := mgr.CreateForTest(sampleGPGSignRequest())
	require.NotEmpty(t, id, "request ID")

	_, ok := mgr.GetPending(id)
	assert.True(t, ok, "request %q is not pending", id)

	events := obs.Events()
	ev := findEvent(events, evCreated)
	require.NotNil(t, ev, "expected a created event, got %v", events)
	assert.Equal(t, id, ev.Request.ID, "event request ID")
}

// A gpg_sign request ends as expired after the manager's timeout, and is no
// longer pending afterwards.
func TestCreate_GPGSign_Expiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 50 * time.Millisecond
		mgr, obs := newObservedManager(ManagerConfig{Timeout: timeout})

		id := mgr.CreateForTest(sampleGPGSignRequest())

		time.Sleep(2 * timeout)
		events := obs.Events()
		require.Len(t, events, 2, "expected Created and Expired events")

		assert.Equal(t, evCreated, events[0].Type)
		assert.Equal(t, evExpired, events[1].Type)
		assert.Equal(t, id, events[1].Request.ID)
		_, ok := mgr.GetPending(id)
		assert.False(t, ok, "expired request %q is still pending", id)
	})
}

// Approving, denying or cancelling a gpg_sign request ends it with that
// resolution, in its end event and in History, and it is no longer pending.
func TestCreate_GPGSign_Resolve(t *testing.T) {
	for _, d := range []Decision{Approval(SurfaceCLI), Denial(SurfaceCLI), DecisionCancelled} {
		t.Run(string(d.Resolution()), func(t *testing.T) {
			mgr, obs := newObservedManager(ManagerConfig{})

			id := mgr.CreateForTest(sampleGPGSignRequest())

			require.NoError(t, mgr.Decide(id, d))

			events := obs.Events()
			require.Len(t, events, 2, "expected created and end events")
			assert.Equal(t, evCreated, events[0].Type)
			assert.Equal(t, eventKind(d.Resolution()), events[1].Type)
			_, ok := mgr.GetPending(id)
			assert.False(t, ok, "resolved request %q is still pending", id)

			history := mgr.History()
			require.Len(t, history, 1)
			assert.Equal(t, d, history[0].Decision)
		})
	}
}

// The pending request carries the GPGSignInfo it was created with.
func TestCreate_GPGSign_InfoPreserved(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	in := sampleGPGSignRequest()
	info, _ := in.GPGSign()
	id := mgr.CreateForTest(in)

	req, ok := mgr.GetPending(id)
	require.True(t, ok, "request %q is not pending", id)
	assert.Equal(t, RequestTypeGPGSign, req.Type())
	got, ok := req.GPGSign()
	require.True(t, ok, "expected GPGSignInfo on pending request")
	assert.Equal(t, info, got)
}

// Concurrent creations each get a distinct ID and all stay pending.
func TestCreate_GPGSign_Concurrent(t *testing.T) {
	mgr := NewManagerForTest(ManagerConfig{})

	const n = 5
	ids := make([]RequestID, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { ids[i] = mgr.CreateForTest(sampleGPGSignRequest()) })
	}
	wg.Wait()

	assert.Len(t, slices.Compact(slices.Sorted(slices.Values(ids))), n, "distinct IDs")

	assert.Equal(t, n, mgr.PendingCount(), "pending requests")
}

// A result decodes back to itself, a missing gpg keeps its exit status for a
// thin client that predates GPGNotRun, and a message without exit_code carries
// no result.
func TestGPGResultJSON(t *testing.T) {
	for _, tc := range []struct {
		res  GPGResult
		json string
	}{
		{GPGRan{Signature: []byte("SIG"), Status: []byte("ok")}, `{"signature":"U0lH","gpg_status":"b2s=","exit_code":0}`},
		{GPGRan{ExitCode: 2}, `{"exit_code":2}`},
		{GPGNotRun{Reason: GPGNotFound}, `{"exit_code":2,"not_run":"not_found"}`},
	} {
		data, err := json.Marshal(tc.res.JSON())
		require.NoError(t, err)
		assert.JSONEq(t, tc.json, string(data))
		var j GPGResultJSON
		require.NoError(t, json.Unmarshal(data, &j))
		got, ok := j.Result()
		require.True(t, ok)
		assert.Equal(t, tc.res, got)
	}
	_, ok := GPGResultJSON{}.Result()
	assert.False(t, ok)
}

// Await returns the History entry of an expired gpg_sign request.
func TestAwait_GPGSignExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := NewManagerForTest(ManagerConfig{Timeout: 20 * time.Millisecond})

		got := mgr.Await(t.Context(), sampleGPGSignRequest())

		assert.Equal(t, ResolutionExpired, got.Decision.Resolution())
		assert.Zero(t, mgr.PendingCount())
	})
}
