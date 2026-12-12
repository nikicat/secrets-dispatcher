// Package sender describes the process behind a request, in the form that the
// API sends and the CLI reads.
package sender

import (
	"fmt"
	"os"
	"slices"
	"strings"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

// A D-Bus unique connection name, such as ":1.123".
type UniqueName string

// Returns the given bus name as a unique name. Reports false for a well-known
// name, which does not start with a colon.
func ParseUniqueName(name string) (UniqueName, bool) {
	return UniqueName(name), strings.HasPrefix(name, ":")
}

// Returns the unique name as a bus name, to address messages to its
// connection.
func (u UniqueName) BusName() dbustypes.Name { return dbustypes.Name(u) }

// The process behind a request.
type Info struct {
	// Nil when the request did not come over D-Bus.
	Sender *UniqueName `json:"sender,omitempty"`
	// The PID that the transport reports for the connection: the bus's, or the
	// socket peer's. On a forwarded bus it belongs to another PID namespace. Nil
	// when the transport does not report it.
	ConnectionPID *procutil.PID `json:"connection_pid,omitempty"`
	// Nil when the transport does not report the caller's user.
	UID *procutil.UID `json:"uid,omitempty"`
	// The process that made the request. Its name is one that any process can
	// set for itself. Nil when /proc has no chain for the caller.
	Invoker *procutil.Invoker `json:"invoker,omitempty"`
	// The caller's unit as systemd reports it. Unlike a process name, the
	// caller cannot choose it.
	SystemdUnit systemd.Unit `json:"systemd_unit,omitempty"`
	// The caller and its ancestors, nearest first, as ChainReader.Chain returns
	// them.
	ProcessChain []procutil.Process `json:"process_chain,omitempty"`
}

// Returns the invoker's process name, or "" when the invoker is unknown.
func (i Info) InvokerName() procutil.ProcessName {
	if i.Invoker == nil {
		return ""
	}
	return i.Invoker.Name
}

// Names the caller for display: the invoker's process name, or else its
// systemd unit.
func (i Info) DisplayName() string {
	if name := i.InvokerName(); name != "" {
		return string(name)
	}
	return string(i.SystemdUnit)
}

// Returns the process chain with each process written by word, nearest first,
// or the display name when there is no chain.
func (i Info) ChainText(word func(procutil.Process) string) string {
	if len(i.ProcessChain) == 0 {
		return i.DisplayName()
	}
	return procutil.JoinChain(i.ProcessChain, word)
}

// Returns the PID to show for the caller: the invoker's, or else the
// connection's. Reports false when neither is known.
func (i Info) DisplayPID() (procutil.PID, bool) {
	switch {
	case i.Invoker != nil:
		return i.Invoker.PID, true
	case i.ConnectionPID != nil:
		return *i.ConnectionPID, true
	}
	return 0, false
}

// Reads the process chains of callers on this machine. The zero value leaves
// no process out and keeps each chain whole.
type ChainReader struct {
	end     procutil.ChainEnd
	selfExe procutil.Path
}

// Returns a reader whose chains end as end says and leave out our own
// executable, which relays requests and makes none. Errors when the path of
// our own executable is unknown.
func NewChainReader(end procutil.ChainEnd) (ChainReader, error) {
	exe, err := os.Executable()
	if err != nil {
		return ChainReader{}, fmt.Errorf("find our own executable: %w", err)
	}
	return ChainReader{end: end, selfExe: procutil.Path(exe)}, nil
}

// Reports whether exe is our own executable.
func (r ChainReader) IsSelf(exe procutil.Path) bool {
	return exe == r.selfExe
}

// Returns pid and its ancestors, nearest first, cut as NewChainReader says.
func (r ChainReader) Chain(pid procutil.PID) []procutil.Process {
	chain := pid.Chain(r.end)
	return slices.DeleteFunc(chain, func(p procutil.Process) bool {
		exe, ok := p.ExePath()
		return ok && r.IsSelf(exe)
	})
}
