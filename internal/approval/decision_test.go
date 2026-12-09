package approval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each decider reads back from the wire that it writes, and shows its label.
func TestDecider_Wire(t *testing.T) {
	for _, tc := range []struct {
		by    decider
		wire  string
		label string
	}{
		{SurfaceWeb, `{"kind":"user","surface":"web"}`, "via web"},
		{ruleDecider("gh-reads"), `{"kind":"rule","rule":"gh-reads"}`, "rule gh-reads"},
		{byBurst, `{"kind":"settled","name":"burst"}`, "burst"},
		{byExpiry, `{"kind":"ended","name":"expiry"}`, "expiry"},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			b, err := json.Marshal(Decider{tc.by})
			require.NoError(t, err)
			assert.JSONEq(t, tc.wire, string(b))
			var got Decider
			require.NoError(t, json.Unmarshal(b, &got))
			assert.Equal(t, Decider{tc.by}, got)
			assert.Equal(t, tc.label, got.Label())
		})
	}
}

// Reading a decider errors on an unknown kind or name, or a rule without a rule.
func TestDecider_UnmarshalRefuses(t *testing.T) {
	for _, wire := range []string{
		`{"kind":"bogus","name":"web"}`,
		`{"kind":"user","surface":"expiry"}`,
		`{"kind":"settled","name":"expiry"}`,
		`{"kind":"rule"}`,
	} {
		var d Decider
		assert.Error(t, json.Unmarshal([]byte(wire), &d), wire)
	}
}
