package poll

import (
	"context"
	"time"
)

// A delay between retries that starts at Min and doubles up to Max.
type Backoff struct {
	Min, Max time.Duration
}

// Calls attempt until ctx ends, then returns ctx's error. Before each retry it
// calls retrying with the error of the attempt and the delay, and waits that
// long. An attempt calls reset once it is under way, so that the next delay
// starts again at b.Min.
func (b Backoff) Retry(ctx context.Context, attempt func(reset func()) error, retrying func(err error, delay time.Duration)) error {
	delay := b.Min
	reset := func() { delay = b.Min }
	for {
		err := attempt(reset)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		retrying(err, delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, b.Max)
	}
}
