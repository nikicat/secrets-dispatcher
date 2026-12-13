package netns

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// The argument that runs the binary as the helper (ADR 0022). main checks it
// before parsing the command line, so it is not a command.
const HelperCommand = "__netns-helper"

// Starts the helper in a new user and network namespace, with conn as its
// fd 3. The namespace maps the caller's uid and gid to themselves, and the
// helper keeps CAP_NET_ADMIN in it to bring its loopback up.
func startHelper(conn *os.File) (*exec.Cmd, error) {
	cmd := exec.Command("/proc/self/exe", HelperCommand)
	cmd.ExtraFiles = []*os.File{conn}
	cmd.Stderr = os.Stderr
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_NET_ADMIN},
		Pdeathsig:   syscall.SIGKILL,
	}
	return cmd, cmd.Start()
}

// Runs the helper in its new namespace, and returns its exit status. It sends
// its handoff over fd 3.
func Helper() int {
	if err := helper(os.NewFile(3, "netns")); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", HelperCommand, err)
		return 1
	}
	return 0
}

func helper(conn *os.File) error {
	if err := loopbackUp(); err != nil {
		return fmt.Errorf("bring lo up: %w", err)
	}
	h, err := listenHere()
	if err != nil {
		return err
	}
	return h.send(conn)
}

func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // a socket only for ioctls
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}
