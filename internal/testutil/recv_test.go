package testutil

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Go returns at once, and its channel yields fn's result when fn ends.
func TestGo(t *testing.T) {
	release := make(chan struct{})
	ch := Go(func() int { <-release; return 42 })
	NoRecv(t, ch)
	close(release)
	assert.Equal(t, 42, Recv(t, ch, time.Second))
}
