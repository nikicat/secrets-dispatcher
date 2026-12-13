package unixsock

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// One end of a unix socket pair that passes open files.
type FileConn struct{ *os.File }

// The two ends of a socket pair: the one this process keeps, and the one it
// gives away.
type FilePair struct{ Ours, Theirs FileConn }

// Returns the ends of a new socket pair.
func NewFilePair() (FilePair, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return FilePair{}, err
	}
	return FilePair{
		Ours:   FileConn{os.NewFile(uintptr(fds[0]), "ours")},
		Theirs: FileConn{os.NewFile(uintptr(fds[1]), "theirs")},
	}, nil
}

// Sends the files in one message.
func (c FileConn) SendFiles(files ...*os.File) error {
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	return unix.Sendmsg(int(c.Fd()), []byte{0}, unix.UnixRights(fds...), nil, 0)
}

// Receives n files in one message. Errors when the peer closed without
// sending them.
func (c FileConn) ReceiveFiles(n int) ([]*os.File, error) {
	oob := make([]byte, unix.CmsgSpace(n*4))
	_, oobn, _, _, err := unix.Recvmsg(int(c.Fd()), make([]byte, 1), oob, unix.MSG_CMSG_CLOEXEC)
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
			files = append(files, os.NewFile(uintptr(fd), "received"))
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
