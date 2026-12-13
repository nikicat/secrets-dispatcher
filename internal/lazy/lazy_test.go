package lazy

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A failed load is tried again at the next Get, and a load that succeeds is the
// last one.
func TestValueRetriesUntilLoaded(t *testing.T) {
	errDown := errors.New("down")
	loads := 0
	v := New(func(context.Context) (int, error) {
		loads++
		if loads < 3 {
			return 0, errDown
		}
		return 42, nil
	})
	for range 2 {
		_, err := v.Get(t.Context())
		require.ErrorIs(t, err, errDown)
	}
	for range 2 {
		got, err := v.Get(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 42, got)
	}
	assert.Equal(t, 3, loads)
}

// Concurrent Gets share one load.
func TestValueLoadsOnceForConcurrentGets(t *testing.T) {
	var mu sync.Mutex
	loads := 0
	v := New(func(context.Context) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		loads++
		return 1, nil
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = v.Get(t.Context()) })
	}
	wg.Wait()
	assert.Equal(t, 1, loads)
}

// A Get that waits for another's load gives up when its context ends.
func TestValueGetEndsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		v := New(func(context.Context) (int, error) {
			<-release
			return 1, nil
		})
		go func() { _, _ = v.Get(context.Background()) }()
		synctest.Wait()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := v.Get(ctx)
		assert.ErrorIs(t, err, context.Canceled)
		close(release)
	})
}
