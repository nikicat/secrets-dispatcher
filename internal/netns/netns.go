// Package netns makes the network namespaces that local profiles' tools join
// to reach the credential proxy (ADR 0022).
package netns

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The proxy's address on each namespace's loopback.
const ProxyAddr = "127.0.0.1:3128"

// The proxy's URL, as HTTPS_PROXY takes it.
const ProxyURL = "http://" + ProxyAddr

// A user and network namespace that holds only a loopback, and the listener at
// ProxyAddr in it.
type Namespace struct {
	Listener net.Listener
	files    nsFiles
}

// Creates a namespace through a helper process and links its files into dir
// (ADR 0022). Errors with os.ErrPermission when the kernel refuses an
// unprivileged user namespace.
func Create(dir Dir) (*Namespace, error) {
	ns, err := spawn()
	if err != nil {
		return nil, err
	}
	if err := ns.files.link(dir); err != nil {
		return nil, errors.Join(err, ns.Listener.Close(), ns.Close())
	}
	return ns, nil
}

// Returns a namespace that a helper process made and handed back.
func spawn() (*Namespace, error) {
	pair, err := unixsock.NewFilePair()
	if err != nil {
		return nil, err
	}
	defer pair.Ours.Close() //nolint:errcheck // only read from
	helper, startErr := startHelper(pair.Theirs)
	pair.Theirs.Close() //nolint:errcheck // the helper holds its own copy
	if startErr != nil {
		return nil, fmt.Errorf("start the namespace helper: %w", startErr)
	}
	h, recvErr := receiveHandoff(pair.Ours)
	if err := errors.Join(helper.Wait(), recvErr); err != nil {
		if recvErr == nil {
			h.close() //nolint:errcheck // the helper's error is the one to report
		}
		return nil, fmt.Errorf("the namespace helper: %w", err)
	}
	return h.namespace()
}

// Closes the namespace's files, and leaves Listener open.
func (n *Namespace) Close() error { return n.files.close() }

// The open files of a user and a network namespace.
type nsFiles struct{ user, net *os.File }

// Opens the files of the namespaces this process is in.
func openSelf() (nsFiles, error) {
	user, err := selfFile(userNS).open()
	if err != nil {
		return nsFiles{}, err
	}
	netFile, err := SelfNet.open()
	if err != nil {
		return nsFiles{}, errors.Join(err, user.Close())
	}
	return nsFiles{user, netFile}, nil
}

// Links the files into dir. The links point into this process's /proc, so they
// work while it runs.
func (f nsFiles) link(dir Dir) error {
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return err
	}
	if err := dir.User().linkTo(fdFile(f.user)); err != nil {
		return err
	}
	return dir.Net().linkTo(fdFile(f.net))
}

func (f nsFiles) close() error { return errors.Join(f.user.Close(), f.net.Close()) }
