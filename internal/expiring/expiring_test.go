package expiring

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestAddRejectsUnexpiredKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Set[string]
		assert.True(t, s.Add("a", time.Now().Add(time.Minute)))
		assert.False(t, s.Add("a", time.Now().Add(time.Hour)))
		assert.True(t, s.Add("b", time.Now().Add(time.Minute)))
	})
}

func TestAddAcceptsKeyAtItsExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Set[string]
		assert.True(t, s.Add("a", time.Now().Add(time.Minute)))
		time.Sleep(time.Minute - time.Nanosecond)
		assert.False(t, s.Add("a", time.Now().Add(time.Minute)))
		time.Sleep(time.Nanosecond)
		assert.True(t, s.Add("a", time.Now().Add(time.Minute)))
	})
}

func TestAddDropsExpiredKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Set[int]
		for i := range 3 {
			s.Add(i, time.Now().Add(time.Second))
		}
		s.Add(99, time.Now().Add(time.Hour))
		time.Sleep(time.Second)
		s.Add(100, time.Now().Add(time.Hour))
		assert.Len(t, s.keys.entries, 2)
	})
}

func TestAddRejectsPastExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Set[string]
		assert.False(t, s.Add("a", time.Now()))
		assert.False(t, s.Add("a", time.Now().Add(-time.Second)))
		assert.Empty(t, s.keys.entries)
		assert.True(t, s.Add("a", time.Now().Add(time.Minute)))
	})
}

func TestPutDropsExpiredKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m Map[int, struct{}]
		m.Put(1, struct{}{}, time.Now().Add(time.Second))
		time.Sleep(time.Second)
		m.Put(2, struct{}{}, time.Now().Add(time.Second))
		assert.Len(t, m.entries, 1)
	})
}

func TestMapGetExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m Map[string, int]
		_, ok := m.Get("a")
		assert.False(t, ok)
		m.Put("a", 1, time.Now().Add(time.Minute))
		m.Put("a", 2, time.Now().Add(2*time.Minute))
		v, ok := m.Get("a")
		assert.True(t, ok)
		assert.Equal(t, 2, v)
		time.Sleep(2 * time.Minute)
		_, ok = m.Get("a")
		assert.False(t, ok)
	})
}

func TestGetOrComputeReusesUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m Map[string, int]
		calls := 0
		compute := func() (int, error) { calls++; return calls, nil }
		v, err := m.GetOrCompute("a", time.Minute, compute)
		assert.NoError(t, err)
		assert.Equal(t, 1, v)
		v, _ = m.GetOrCompute("a", time.Minute, compute)
		assert.Equal(t, 1, v)
		time.Sleep(time.Minute)
		v, _ = m.GetOrCompute("a", time.Minute, compute)
		assert.Equal(t, 2, v)
	})
}

func TestGetOrComputeKeepsNoError(t *testing.T) {
	var m Map[string, int]
	_, err := m.GetOrCompute("a", time.Minute, func() (int, error) { return 1, errors.New("failed") })
	assert.EqualError(t, err, "failed")
	_, ok := m.Get("a")
	assert.False(t, ok)
}
