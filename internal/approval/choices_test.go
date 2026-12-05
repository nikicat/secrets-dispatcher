package approval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChoiceJSON(t *testing.T) {
	scope := AutoApproveScope{InvokerExe: "/usr/bin/gh", RequestType: RequestTypeSearch, Payload: SearchScope{}}
	for _, tc := range []struct {
		choice Choice
		json   string
	}{
		{ApproveChoice(), `{"id":"approve"}`},
		{AutoApproveChoice(scope), `{"id":"auto_approve","scope":{"invoker_exe":"/usr/bin/gh","request_type":"search","data":{}}}`},
		{DenyChoice(), `{"id":"deny"}`},
	} {
		t.Run(string(tc.choice.ID()), func(t *testing.T) {
			data, err := json.Marshal(tc.choice)
			require.NoError(t, err)
			assert.JSONEq(t, tc.json, string(data))
			var decoded Choice
			require.NoError(t, json.Unmarshal(data, &decoded))
			assert.Equal(t, tc.choice, decoded)
		})
	}
}

// A choice that a newer daemon offers keeps its id. An auto-approve choice of a
// request type that this build does not know keeps its scope as it was sent,
// and that scope covers no request.
func TestChoiceUnmarshal_Unknown(t *testing.T) {
	var c Choice
	require.NoError(t, json.Unmarshal([]byte(`{"id":"maybe"}`), &c))
	assert.Equal(t, ChoiceID("maybe"), c.ID())
	_, ok := c.Scope()
	assert.False(t, ok)

	const sent = `{"id":"auto_approve","scope":{"invoker_exe":"/usr/bin/curl","request_type":"http","data":{"host":"api.github.com"}}}`
	require.NoError(t, json.Unmarshal([]byte(sent), &c))
	scope, ok := c.Scope()
	require.True(t, ok)
	assert.False(t, scope.Payload.covers(SearchPayload{}))
	again, err := json.Marshal(c)
	require.NoError(t, err)
	assert.JSONEq(t, sent, string(again))
}

func TestChoiceUnmarshal_AutoApproveWithoutScope(t *testing.T) {
	var c Choice
	assert.ErrorContains(t, json.Unmarshal([]byte(`{"id":"auto_approve"}`), &c), "has no scope")
}
