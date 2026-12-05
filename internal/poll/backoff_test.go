package poll

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

// The delay doubles up to Max, starts again at Min after a reset, and Retry
// returns once ctx ends.
func TestBackoffRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		b := Backoff{Min: time.Second, Max: 4 * time.Second}
		calls := 0
		var delays []time.Duration
		err := b.Retry(ctx, func(reset func()) error {
			calls++
			switch calls {
			case 5:
				reset()
			case 7:
				cancel()
			}
			return errors.New("down")
		}, func(err error, delay time.Duration) {
			assert.EqualError(t, err, "down")
			delays = append(delays, delay)
		})
		assert.ErrorIs(t, err, context.Canceled)
		s := time.Second
		assert.Equal(t, []time.Duration{s, 2 * s, 4 * s, 4 * s, s, 2 * s}, delays)
	})
}
