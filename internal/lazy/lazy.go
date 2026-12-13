// Package lazy provides a value that loads on first use.
package lazy

import "context"

// A value that loads at its first Get. A load that fails is tried again at the
// next Get, until one succeeds. Safe for concurrent use: a Get waits for a load
// in progress.
type Value[T any] struct {
	load  func(context.Context) (T, error)
	turn  chan struct{}
	value *T
}

// Returns the value that load gives.
func New[T any](load func(context.Context) (T, error)) *Value[T] {
	return &Value[T]{load: load, turn: make(chan struct{}, 1)}
}

// Returns the value, and loads it when no load has succeeded yet. Errors with
// the load's error, or when ctx ends first.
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
