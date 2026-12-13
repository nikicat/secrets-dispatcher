// Package netns makes the network namespaces that local profiles' tools join
// to reach the credential proxy (ADR 0022).
package netns

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// The proxy's address on each namespace's loopback.
const ProxyAddr = "127.0.0.1:3128"

// The proxy's URL, as HTTPS_PROXY takes it.
const ProxyURL = "http://" + ProxyAddr

// A user and network namespace that holds only a loopback, and the listener at
// ProxyAddr in it.
type Namespace struct {
	Listener net.Listener
	user     *os.File
	net      *os.File
}

// Creates a namespace through a helper process (ADR 0022). Errors when the
// kernel refuses an unprivileged user namespace.
func Create() (*Namespace, error) {
	ours, theirs, err := socketPair()
	if err != nil {
		return nil, err
	}
	defer ours.Close() //nolint:errcheck // only read from
	helper, startErr := startHelper(theirs)
	theirs.Close() //nolint:errcheck // the helper holds its own copy
	if startErr != nil {
		return nil, fmt.Errorf("start the namespace helper: %w", startErr)
	}
	h, recvErr := receiveHandoff(ours)
	if err := errors.Join(helper.Wait(), recvErr); err != nil {
		if recvErr == nil {
			h.close() //nolint:errcheck // the helper's error is the one to report
		}
		return nil, fmt.Errorf("the namespace helper: %w", err)
	}
	return h.namespace()
}

// Links the namespace files into dir. The links point into this process's
// /proc, so they work while it runs.
func (n *Namespace) Link(dir Dir) error {
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return err
	}
	for link, f := range map[File]*os.File{dir.User(): n.user, dir.Net(): n.net} {
		if err := os.Remove(string(link)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Symlink(string(fdFile(f)), string(link)); err != nil {
			return err
		}
	}
	return nil
}

// Closes the namespace files, but not the listener, which its server closes.
// The namespace goes away once nothing holds it.
func (n *Namespace) Close() error {
	return errors.Join(n.user.Close(), n.net.Close())
}
