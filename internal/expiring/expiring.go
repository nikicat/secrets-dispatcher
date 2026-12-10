// Package expiring provides a map and a set whose keys expire.
package expiring

import (
	"maps"
	"sync"
	"time"
)

// A map whose keys are each held until their expiry. The zero value is an
// empty map. Safe for concurrent use.
type Map[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]entry[V]
}

type entry[V any] struct {
	value   V
	expires time.Time
}

// Holds the value under the key until the expiry, replacing what the key had.
// Drops the keys that have expired. A key expires once time.Now reaches its
// expiry.
func (m *Map[K, V]) Put(key K, value V, expires time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(key, value, expires)
}

// Puts the value as Put does, unless the key is held and has not expired.
// Reports false, and puts nothing, then or when the expiry has passed.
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

// Removes every key for which the given function reports true.
func (m *Map[K, V]) DeleteFunc(del func(K) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.entries, func(k K, _ entry[V]) bool { return del(k) })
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

// Adds the given key to the set until the given expiry. Reports false, and adds
// nothing, when the expiry has passed or when the key is already in the set
// and has not expired.
func (s *Set[K]) Add(key K, expires time.Time) bool { return s.keys.Add(key, struct{}{}, expires) }

// Holds the given key in the set until the given expiry, replacing the expiry
// it had.
func (s *Set[K]) Put(key K, expires time.Time) { s.keys.Put(key, struct{}{}, expires) }

// Checks whether the given key is in the set and has not expired.
func (s *Set[K]) Has(key K) bool {
	_, ok := s.keys.Get(key)
	return ok
}

// Removes every key for which the given function reports true.
func (s *Set[K]) DeleteFunc(del func(K) bool) { s.keys.DeleteFunc(del) }

func passed(expiry, now time.Time) bool {
	return !now.Before(expiry)
}
