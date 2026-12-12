package proxy

import (
	"fmt"
	"log/slog"

	"github.com/godbus/dbus/v5"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/systemd"
)

// The bus and systemd queries that resolve a sender.
type dbusClient interface {
	connectionPID(name sender.UniqueName) (procutil.PID, error)
	connectionUser(name sender.UniqueName) (procutil.UID, error)
	unitByPID(pid procutil.PID) (systemd.Unit, error)
}

type SenderInfoResolver struct {
	client dbusClient
	// The claim of the bus whose senders it resolves.
	claim approval.ClientClaim
	scope senderScope
}

func newSenderInfoResolver(conn dbustypes.Conn, claim approval.ClientClaim, scope senderScope) *SenderInfoResolver {
	return &SenderInfoResolver{client: realDBusClient{busDaemon{conn}}, claim: claim, scope: scope}
}

// Returns the sender as its bus reports it, with what the scope adds. The bus
// is asked in a way that works over an SSH tunnel (ADR 0003).
func (r *SenderInfoResolver) Resolve(name sender.UniqueName) approval.SenderInfo {
	info := r.claim.Sender(name)

	if uid, err := r.client.connectionUser(name); err != nil {
		slog.Warn("failed to get connection UID", "sender", name, "error", err)
	} else {
		info.UID = &uid
	}

	pid, err := r.client.connectionPID(name)
	if err != nil {
		slog.Warn("failed to get connection PID", "sender", name, "error", err)
		return info
	}
	info.ConnectionPID = &pid
	r.scope.describe(r.client, pid, &info.Info)
	return info
}

// Where a bus's senders run, which decides what this machine can add to what
// the bus reports about them.
type senderScope interface {
	// Adds what this machine knows about the process with the given connection
	// PID.
	describe(client dbusClient, pid procutil.PID, info *sender.Info)
}

// Returns the scope of a bus whose senders run here, with chains that the
// given reader reads, or of a forwarded bus when it is nil.
func scopeOf(local *sender.ChainReader) senderScope {
	if local == nil {
		return forwardedScope{}
	}
	return localScope{*local}
}

// A bus whose senders run on this machine: systemd gives their unit and /proc
// their chain and invoker.
type localScope struct {
	chains sender.ChainReader
}

func (s localScope) describe(client dbusClient, pid procutil.PID, info *sender.Info) {
	if unit, err := client.unitByPID(pid); err != nil {
		slog.Debug("failed to get unit by PID", "pid", pid, "error", err)
	} else {
		info.SystemdUnit = unit
	}

	if chain := s.chains.Chain(pid); len(chain) > 0 {
		info.ProcessChain = chain
		if invoker, ok := pid.Invoker(); ok {
			info.Invoker = &invoker
		}
	}
}

// A bus forwarded from another machine or container. Its PIDs belong to
// another PID namespace, so /proc and systemd here would describe an unrelated
// process, and nothing is added.
type forwardedScope struct{}

func (forwardedScope) describe(dbusClient, procutil.PID, *sender.Info) {}

type realDBusClient struct {
	busDaemon
}

func (c realDBusClient) unitByPID(pid procutil.PID) (systemd.Unit, error) {
	obj := c.conn.Object(systemd.BusName, systemd.ManagerPath)
	call := obj.Call(systemd.ManagerGetUnitByPID, 0, pid)
	if call.Err != nil {
		return "", call.Err
	}

	var unitPath dbus.ObjectPath
	if err := call.Store(&unitPath); err != nil {
		return "", err
	}

	unitName, ok := systemd.UnitFromObjectPath(unitPath)
	if !ok {
		return "", fmt.Errorf("GetUnitByPID returned %q, which is not a unit path", unitPath)
	}
	slog.Debug("decoded unit path", "path", string(unitPath), "unit", unitName)
	return unitName, nil
}
