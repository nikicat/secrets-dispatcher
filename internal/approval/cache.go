package approval

import (
	"sync"

	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// The client names that running buses hold, each under its own claim
// (ADR 0004).
type clientClaims struct {
	mu      sync.Mutex
	clients map[ClientName]ClientClaim // the claims of running buses
	claims  claimGen                   // the last claim made
}

// Numbers the claims of client names, from 1. A sender that no claim covers
// has claim 0.
type claimGen uint64

// A bus's hold on a client name.
type ClientClaim struct {
	Name ClientName
	gen  claimGen
}

// Returns the sender with the given unique name on the bus that holds c.
func (c ClientClaim) Sender(name sender.UniqueName) SenderInfo {
	return SenderInfo{Client: c.Name, Sender: &name, claim: c.gen}
}

func (c *clientClaims) claim(name ClientName) (ClientClaim, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, held := c.clients[name]; held {
		return ClientClaim{}, false
	}
	if c.clients == nil {
		c.clients = map[ClientName]ClientClaim{}
	}
	c.claims++
	claim := ClientClaim{Name: name, gen: c.claims}
	c.clients[name] = claim
	return claim, true
}

func (c *clientClaims) release(claim ClientClaim) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clients[claim.Name] == claim {
		delete(c.clients, claim.Name)
	}
}

// Claims the given client name for a bus. Reports false when another bus
// already holds the name, so that one name never stands for two buses at once.
func (m *Manager) ClaimClient(name ClientName) (ClientClaim, bool) {
	return m.claims.claim(name)
}

// Releases the claim after its bus has stopped, and drops the rules for its
// connections.
func (m *Manager) ReleaseClient(c ClientClaim) {
	m.claims.release(c)
	m.dropBurstRules(c)
}
