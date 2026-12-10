package strs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type name string

func TestTruncate(t *testing.T) {
	assert.Equal(t, "héllo", Truncate("héllo", 5))
	assert.Equal(t, "hél…", Truncate("héllo", 4))
}

func TestOneLine(t *testing.T) {
	assert.Equal(t, "a b c", OneLine(" a\n\tb  c\n"))
}

func TestJoinNonEmpty(t *testing.T) {
	parts := []string{"a", "", "b"}
	assert.Equal(t, "a · b", JoinNonEmpty(" · ", parts...))
	assert.Equal(t, []string{"a", "", "b"}, parts)
	assert.Empty(t, JoinNonEmpty("\n", "", ""))
}

func TestOf(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, Of([]name{"a", "b"}))
	assert.Empty(t, Of[name](nil))
}

func TestFirstRepeat(t *testing.T) {
	self := func(n name) name { return n }
	assert.Equal(t, 2, FirstRepeat([]name{"alice", "bob", "alice", "bob"}, self))
	assert.Equal(t, -1, FirstRepeat([]name{"alice", "bob"}, self))
	assert.Equal(t, -1, FirstRepeat(nil, self))
}

func TestParseSlug(t *testing.T) {
	got, err := ParseSlug[name]("name", "alice-laptop2")
	require.NoError(t, err)
	assert.Equal(t, name("alice-laptop2"), got)
	for _, s := range []string{"", "-alice", "Alice", "../api", "alice.laptop"} {
		_, err := ParseSlug[name]("name", s)
		assert.ErrorContains(t, err, `invalid name "`+s+`"`)
	}
}
