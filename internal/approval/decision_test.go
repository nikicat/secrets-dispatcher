package approval

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each decider reads back from the wire that it writes, which carries its label.
func TestDecider_Wire(t *testing.T) {
	for _, tc := range []struct {
		by   decider
		wire string
	}{
		{SurfaceCLI, `{"kind":"user","surface":"cli","label":"via cli"}`},
		{SessionName("phone"), `{"kind":"user","surface":"web","name":"phone","label":"via web (phone)"}`},
		{ruleDecider("gh-reads"), `{"kind":"rule","rule":"gh-reads","label":"rule gh-reads"}`},
		{byBurst, `{"kind":"settled","name":"burst","label":"burst"}`},
		{byExpiry, `{"kind":"ended","name":"expiry","label":"expiry"}`},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			b, err := json.Marshal(Decider{tc.by})
			require.NoError(t, err)
			assert.JSONEq(t, tc.wire, string(b))
			var got Decider
			require.NoError(t, json.Unmarshal(b, &got))
			assert.Equal(t, Decider{tc.by}, got)
		})
	}
}

// A decider of a kind or name that this build does not know, or a web answer
// without a session from an older daemon, reads back as the wire it came from
// and shows the label it was sent.
func TestDecider_Other(t *testing.T) {
	for _, tc := range []struct {
		wire  string
		label string
	}{
		{`{"kind":"bogus","name":"web","label":"web"}`, "web"},
		{`{"kind":"user","surface":"expiry","label":"expiry"}`, "expiry"},
		{`{"kind":"user","surface":"web","label":"via web"}`, "via web"},
		{`{"kind":"settled","name":"expiry","label":"expiry"}`, "expiry"},
		{`{"kind":"user","surface":"cli","name":"x","label":"x"}`, "x"},
		{`{"kind":"bogus","name":"x","label":"Some label"}`, "Some label"},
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
	assert.JSONEq(t, `{"kind":"","label":""}`, string(b))
}

// Reading a rule decider without a rule errors.
func TestDecider_UnmarshalRefuses(t *testing.T) {
	var d Decider
	assert.Error(t, json.Unmarshal([]byte(`{"kind":"rule"}`), &d))
}
