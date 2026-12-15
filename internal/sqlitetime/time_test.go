package sqlitetime

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTimeRoundTrips(t *testing.T) {
	want := Time{time.UnixMilli(1_797_288_132_094)}
	v, err := want.Value()
	require.NoError(t, err)
	var got Time
	require.NoError(t, got.Scan(v))
	assert.True(t, want.Equal(got.Time))
	assert.Error(t, got.Scan("not a number"))
}
