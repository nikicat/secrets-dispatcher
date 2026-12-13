package netns

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// A file that names a namespace, such as /proc/self/ns/net or a link to one.
// nsenter joins the namespace that it names.
type File string

// The kind of a namespace, as /proc/<pid>/ns names its file.
type kind string

const (
	userNS kind = "user"
	netNS  kind = "net"
)

// Returns this process's namespace file of the kind.
func selfFile(k kind) File { return File("/proc/self/ns/" + string(k)) }

// This process's network namespace.
var SelfNet = selfFile(netNS)

// Returns the path of this process's open file, through /proc.
func fdFile(f *os.File) File { return File(fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())) }

func (f File) open() (*os.File, error) { return os.Open(string(f)) }

// Makes f a link to target, replacing a stale link.
func (f File) linkTo(target File) error {
	if err := os.Remove(string(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(string(target), string(f))
}

// Returns the identity of the namespace that the file names.
func (f File) ID() (ID, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(string(f), &st); err != nil {
		return ID{}, err
	}
	return ID{st.Dev, st.Ino}, nil
}

// The identity of a namespace: its file's device and inode.
type ID struct{ dev, ino uint64 }

func (id ID) String() string { return fmt.Sprintf("%d:%d", id.dev, id.ino) }

func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

// Errors when the text is not the form that MarshalText gives.
func (id *ID) UnmarshalText(text []byte) error {
	devText, inoText, ok := strings.Cut(string(text), ":")
	if !ok {
		return fmt.Errorf("namespace ID %q: no colon", text)
	}
	dev, err := strconv.ParseUint(devText, 10, 64)
	if err != nil {
		return fmt.Errorf("namespace ID %q: %w", text, err)
	}
	ino, err := strconv.ParseUint(inoText, 10, 64)
	if err != nil {
		return fmt.Errorf("namespace ID %q: %w", text, err)
	}
	*id = ID{dev, ino}
	return nil
}

// A directory that holds a namespace's files (ADR 0022).
type Dir string

func (d Dir) User() File { return d.file(userNS) }

func (d Dir) Net() File { return d.file(netNS) }

func (d Dir) file(k kind) File { return File(filepath.Join(string(d), string(k))) }

// Returns the nsenter command that runs argv in the namespace. argv keeps its
// uid there, and gets no capabilities.
func (d Dir) EnterCommand(argv ...string) []string {
	return append([]string{"nsenter", "--user=" + string(d.User()), "--net=" + string(d.Net()), "--preserve-credentials", "--"}, argv...)
}
