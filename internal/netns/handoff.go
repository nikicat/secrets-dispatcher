package netns

import (
	"errors"
	"net"
	"os"

	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The files the helper sends back over the socket pair (ADR 0022).
type handoff struct {
	listener *os.File
	ns       nsFiles
}

// Returns the handoff of this process: a listener at ProxyAddr, and the files
// of the namespaces it is in.
func listenHere() (handoff, error) {
	listener, err := net.Listen("tcp", ProxyAddr)
	if err != nil {
		return handoff{}, err
	}
	lf, err := listener.(*net.TCPListener).File()
	if err != nil {
		return handoff{}, err
	}
	ns, err := openSelf()
	if err != nil {
		return handoff{}, errors.Join(err, lf.Close())
	}
	return handoff{lf, ns}, nil
}

// Returns the handoff's files in the order they cross the socket.
func (h handoff) files() []*os.File { return []*os.File{h.listener, h.ns.user, h.ns.net} }

// Returns the handoff whose files() are files.
func handoffOf(files []*os.File) handoff {
	return handoff{files[0], nsFiles{files[1], files[2]}}
}

func (h handoff) send(conn unixsock.FileConn) error { return conn.SendFiles(h.files()...) }

// Receives a handoff. Errors when the peer closed without sending one.
func receiveHandoff(conn unixsock.FileConn) (handoff, error) {
	files, err := conn.ReceiveFiles(len(handoff{}.files()))
	if err != nil {
		return handoff{}, err
	}
	return handoffOf(files), nil
}

// Returns the namespace that the handoff holds. It takes the handoff's files.
func (h handoff) namespace() (*Namespace, error) {
	listener, err := net.FileListener(h.listener)
	h.listener.Close() //nolint:errcheck // FileListener made its own copy
	if err != nil {
		return nil, errors.Join(err, h.ns.close())
	}
	return &Namespace{Listener: listener, files: h.ns}, nil
}

func (h handoff) close() error { return errors.Join(h.listener.Close(), h.ns.close()) }
