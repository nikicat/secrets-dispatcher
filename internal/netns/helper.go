package netns

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The argument that runs the binary as the helper (ADR 0022).
const helperArg = "__netns-helper"

// Checks whether args, the command line after the program name, start the
// helper (ADR 0022). Check it before parsing the command line, since the
// helper's argument is not a subcommand.
func IsHelper(args []string) bool { return len(args) > 0 && args[0] == helperArg }

// The helper's end of the socket pair: the first of its ExtraFiles.
const helperConnFD = 3

// Starts the helper in a new user and network namespace (ADR 0022), with conn
// as its first extra file.
func startHelper(conn unixsock.FileConn) (*exec.Cmd, error) {
	cmd := exec.Command("/proc/self/exe", helperArg)
	cmd.ExtraFiles = []*os.File{conn.File}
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

// The helper's exit status when its namespace grants no capabilities, as
// AppArmor's restrict_unprivileged_userns leaves it.
const exitNoPermission = 77

// Runs the helper in its new namespace, and returns its exit status.
func Helper() int {
	if err := helper(unixsock.FileConn{File: os.NewFile(helperConnFD, "netns")}); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", helperArg, err)
		if errors.Is(err, os.ErrPermission) {
			return exitNoPermission
		}
		return 1
	}
	return 0
}

// Returns the error that the helper's exit stands for, given what Cmd.Wait
// returned. It wraps os.ErrPermission when the namespace granted no
// capabilities.
func helperExitErr(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == exitNoPermission {
		return fmt.Errorf("%w: %w", os.ErrPermission, err)
	}
	return err
}

func helper(conn unixsock.FileConn) error {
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
	defer unix.Close(fd)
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
