package pushnotify

import (
	"context"
	"sync"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The rounds of pushes in flight. Once closed, it starts no more.
type rounds struct {
	// Cancelled once close has waited sendTimeout.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	closed bool
}

func newRounds() *rounds {
	ctx, cancel := context.WithCancel(context.Background())
	return &rounds{ctx: ctx, cancel: cancel}
}

// Runs the round in a goroutine of its own. Reports false, and runs nothing,
// once closed.
func (r *rounds) start(round func(context.Context)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.wg.Go(func() { round(r.ctx) })
	return true
}

func (r *rounds) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	timer := time.AfterFunc(sendTimeout, r.cancel)
	defer timer.Stop()
	r.wg.Wait()
	r.cancel()
}

// The created rounds of the requests that have not ended. A channel closes once
// its round has run, or once Close has refused it. The channel of a round that
// the request's end cancels is dropped unclosed.
type createdRounds struct {
	mu   sync.Mutex
	done map[approval.RequestID]chan struct{}
}

func (c *createdRounds) add(id approval.RequestID) chan<- struct{} {
	done := make(chan struct{})
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done[id] = done
	return done
}

// Forgets the request's created round, and returns the channel that closes
// once it has run. The channel is closed already when the request has none.
func (c *createdRounds) take(id approval.RequestID) <-chan struct{} {
	c.mu.Lock()
	done, ok := c.done[id]
	delete(c.done, id)
	c.mu.Unlock()
	if !ok {
		done = make(chan struct{})
		close(done)
	}
	return done
}
