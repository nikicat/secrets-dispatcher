// Package lazy provides a value that loads at its first use, and loads again
// after a load fails, unlike sync.OnceValues.
package lazy

import "context"

// Safe for concurrent use. A Get waits for a load in progress, and runs its own
// load when that one fails.
type Value[T any] struct {
	load  func(context.Context) (T, error)
	turn  chan struct{}
	value *T
}

func New[T any](load func(context.Context) (T, error)) *Value[T] {
	return &Value[T]{load: load, turn: make(chan struct{}, 1)}
}

// Returns the value, and loads it with ctx when no load has succeeded yet.
// Errors with the load's error, or when ctx has ended before the Get takes its
// turn to read or load the value.
func (v *Value[T]) Get(ctx context.Context) (T, error) {
	var zero T
	select {
	case v.turn <- struct{}{}:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	defer func() { <-v.turn }()
	if v.value != nil {
		return *v.value, nil
	}
	value, err := v.load(ctx)
	if err != nil {
		return zero, err
	}
	v.value = &value
	return value, nil
}
