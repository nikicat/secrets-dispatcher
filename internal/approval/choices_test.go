package approval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChoiceJSON(t *testing.T) {
	rule := Rule{Action: RuleApprove, Client: MustGlob("local"), Process: &ProcessMatcher{Invoker: MustGlob("/usr/bin/gh")},
		Operation: Globs{MustGlob("ssh.sign")}, Params: map[ParamName]Globs{ParamHost: {LiteralGlob("")}}}
	for _, tc := range []struct {
		choice Choice
		json   string
	}{
		{ApproveChoice(), `{"id":"approve"}`},
		{AutoApproveChoice(rule), `{"id":"auto_approve","rule":{"action":"approve","client":"local","process":{"invoker":"/usr/bin/gh"},"operation":["ssh.sign"],"params":{"host":[""]}}}`},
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

// A choice that a newer daemon offers keeps its id.
func TestChoiceUnmarshal_Unknown(t *testing.T) {
	var c Choice
	require.NoError(t, json.Unmarshal([]byte(`{"id":"maybe"}`), &c))
	assert.Equal(t, ChoiceID("maybe"), c.ID())
	_, ok := c.Rule()
	assert.False(t, ok)
}

func TestChoiceUnmarshal_AutoApproveWithoutRule(t *testing.T) {
	var c Choice
	assert.ErrorContains(t, json.Unmarshal([]byte(`{"id":"auto_approve"}`), &c), "has no rule")
}
