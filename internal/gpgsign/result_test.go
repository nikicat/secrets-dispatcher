package gpgsign

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A result decodes back to itself, a NotRun carries exit status 2, and a wire
// form without exit_code carries no result.
func TestResultJSON(t *testing.T) {
	for _, tc := range []struct {
		res  Result
		json string
	}{
		{Ran{Signature: []byte("SIG"), Status: []byte("ok")}, `{"signature":"U0lH","gpg_status":"b2s=","exit_code":0}`},
		{Ran{ExitCode: 2}, `{"exit_code":2}`},
		{NotRun{Reason: NotFound}, `{"exit_code":2,"not_run":"not_found"}`},
	} {
		data, err := json.Marshal(tc.res.json())
		require.NoError(t, err)
		assert.JSONEq(t, tc.json, string(data))
		var j resultJSON
		require.NoError(t, json.Unmarshal(data, &j))
		got, ok := j.Result()
		require.True(t, ok)
		assert.Equal(t, tc.res, got)
	}
	_, ok := resultJSON{}.Result()
	assert.False(t, ok)
}
