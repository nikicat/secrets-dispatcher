// Package expiring provides a map and a set whose keys expire.
package expiring

import (
	"maps"
	"sync"
	"time"
)

// A map whose keys are each held until their expiry. A key expires once
// time.Now reaches its expiry. The zero value is an empty map. Safe for
// concurrent use.
type Map[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]entry[V]
}

type entry[V any] struct {
	value   V
	expires time.Time
}

// Holds the value under the key until the expiry, replacing what the key had.
func (m *Map[K, V]) Put(key K, value V, expires time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(key, value, expires)
}

// Puts the value as Put does and reports true. Reports false and puts nothing
// when the key holds a value that has not expired, or when the expiry has passed.
func (m *Map[K, V]) Add(key K, value V, expires time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, held := m.get(key); held || passed(expires, time.Now()) {
		return false
	}
	m.put(key, value, expires)
	return true
}

// Returns the key's value, or false when the key is missing or has expired.
func (m *Map[K, V]) Get(key K) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.get(key)
}

// Returns the key's value, or else the value that compute returns, which the
// key then holds for ttl. Errors with compute's error, and puts nothing. Two
// callers may both run compute for one key, since it runs unlocked.
func (m *Map[K, V]) GetOrCompute(key K, ttl time.Duration, compute func() (V, error)) (V, error) {
	if value, ok := m.Get(key); ok {
		return value, nil
	}
	value, err := compute()
	if err != nil {
		var zero V
		return zero, err
	}
	m.Put(key, value, time.Now().Add(ttl))
	return value, nil
}

func (m *Map[K, V]) put(key K, value V, expires time.Time) {
	now := time.Now()
	maps.DeleteFunc(m.entries, func(_ K, e entry[V]) bool { return passed(e.expires, now) })
	if m.entries == nil {
		m.entries = make(map[K]entry[V])
	}
	m.entries[key] = entry[V]{value, expires}
}

func (m *Map[K, V]) get(key K) (V, bool) {
	e, ok := m.entries[key]
	if !ok || passed(e.expires, time.Now()) {
		var zero V
		return zero, false
	}
	return e.value, true
}

// A set of keys, each held until its expiry. The zero value is an empty set.
// Safe for concurrent use.
type Set[K comparable] struct {
	keys Map[K, struct{}]
}

// Adds the key as Map.Add does.
func (s *Set[K]) Add(key K, expires time.Time) bool { return s.keys.Add(key, struct{}{}, expires) }

func passed(expiry, now time.Time) bool {
	return !now.Before(expiry)
}
