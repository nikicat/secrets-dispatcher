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

// A decider of a kind or name that this build does not know reads back as the
// wire it came from, and shows its name.
func TestDecider_Other(t *testing.T) {
	for _, tc := range []struct {
		wire  string
		label string
	}{
		{`{"kind":"bogus","name":"web"}`, "web"},
		{`{"kind":"user","surface":"expiry"}`, "expiry"},
		{`{"kind":"settled","name":"expiry"}`, "expiry"},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			var d Decider
			require.NoError(t, json.Unmarshal([]byte(tc.wire), &d))
			assert.Equal(t, tc.label, d.Label())
			b, err := json.Marshal(d)
			require.NoError(t, err)
			assert.JSONEq(t, tc.wire, string(b))
		})
	}
}

// The zero decider, as a history entry without a "by" decodes, shows and
// writes an empty decider instead of panicking.
func TestDecider_Zero(t *testing.T) {
	var d Decision
	assert.Empty(t, d.By().Label())
	assert.False(t, d.EndsPending())
	b, err := json.Marshal(d.By())
	require.NoError(t, err)
	assert.JSONEq(t, `{"kind":""}`, string(b))
}

// Reading a rule decider without a rule errors.
func TestDecider_UnmarshalRefuses(t *testing.T) {
	var d Decider
	assert.Error(t, json.Unmarshal([]byte(`{"kind":"rule"}`), &d))
}
