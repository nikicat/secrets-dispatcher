package netns

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// What the helper sends the daemon: its listener and its namespace files.
type handoff struct {
	listener *os.File
	user     *os.File
	net      *os.File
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
	user, err := selfFile(userNS).open()
	if err != nil {
		return handoff{}, err
	}
	netFile, err := SelfNet.open()
	if err != nil {
		return handoff{}, err
	}
	return handoff{lf, user, netFile}, nil
}

func (h handoff) send(conn *os.File) error { return sendFiles(conn, h.listener, h.user, h.net) }

// Receives a handoff. Errors when the peer closed without sending one.
func receiveHandoff(conn *os.File) (handoff, error) {
	files, err := receiveFiles(conn, 3)
	if err != nil {
		return handoff{}, err
	}
	return handoff{files[0], files[1], files[2]}, nil
}

// Returns the namespace that the handoff holds. It takes the handoff's files.
func (h handoff) namespace() (*Namespace, error) {
	listener, err := net.FileListener(h.listener)
	h.listener.Close() //nolint:errcheck // FileListener made its own copy
	if err != nil {
		return nil, errors.Join(err, h.user.Close(), h.net.Close())
	}
	return &Namespace{Listener: listener, user: h.user, net: h.net}, nil
}

func (h handoff) close() error { return closeAll([]*os.File{h.listener, h.user, h.net}) }

// Returns the two ends of a new unix socket pair.
func socketPair() (*os.File, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "netns"), os.NewFile(uintptr(fds[1]), "netns helper"), nil
}

// Sends the files in one message.
func sendFiles(conn *os.File, files ...*os.File) error {
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	return unix.Sendmsg(int(conn.Fd()), []byte{0}, unix.UnixRights(fds...), nil, 0)
}

// Receives n files in one message. Errors when the peer closed without
// sending them.
func receiveFiles(conn *os.File, n int) ([]*os.File, error) {
	oob := make([]byte, unix.CmsgSpace(n*4))
	_, oobn, _, _, err := unix.Recvmsg(int(conn.Fd()), make([]byte, 1), oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	var files []*os.File
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			return nil, errors.Join(err, closeAll(files))
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "netns"))
		}
	}
	if len(files) != n {
		return nil, errors.Join(fmt.Errorf("received %d files, want %d", len(files), n), closeAll(files))
	}
	return files, nil
}

func closeAll(files []*os.File) error {
	var errs []error
	for _, f := range files {
		errs = append(errs, f.Close())
	}
	return errors.Join(errs...)
}
