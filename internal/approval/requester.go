package approval

import (
	"encoding/json"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Who asks for a request, as the frontends show it (ADR 0016). It is a process
// on this machine's session bus, a process that asks the SSH agent, or a process
// on a remote host. The zero value is a process that nothing is known about.
//
// It wraps RequesterVariant because encoding/json cannot decode into an
// interface, and so that its zero value is usable.
type Requester struct{ variant RequesterVariant }

// The name that a frontend shows for a requester of any kind, even one it does
// not know (ADR 0016).
type RequesterName string

// The variants of Requester: ProcessRequester, SSHAgentRequester,
// RemoteRequester, and OtherRequester for a kind that this build does not know.
// No other package can add one.
type RequesterVariant interface {
	Name() RequesterName
	kind() RequesterKind
	// Returns the sender that the requester was made from, as
	// SenderInfo.Requester takes it.
	senderInfo() SenderInfo
	// Returns who asks, as the subject of a request (ADR 0021), in plain text
	// that a frontend escapes for its medium (ADR 0016). The given word writes
	// each process of a process chain.
	Subject(word func(procutil.Process) string) string
}

// Names a variant of Requester in its JSON.
type RequesterKind string

const (
	RequesterProcess  RequesterKind = "process"
	RequesterSSHAgent RequesterKind = "ssh_agent"
	RequesterRemote   RequesterKind = "remote"
)

// A process on this machine's session bus, or one that the daemon could not
// identify.
type ProcessRequester struct{ sender.Info }

// A process on this machine that asks the SSH agent.
type SSHAgentRequester struct{ sender.Info }

// A process on a remote host, which is named by the client it comes through
// (ADR 0003). Info holds what that host's bus reports.
type RemoteRequester struct {
	Client ClientName
	sender.Info
}

// A requester of a kind that a newer daemon sends and this build does not know.
// A frontend still shows its name (ADR 0016).
type OtherRequester struct {
	Kind RequesterKind
	name RequesterName
	sender.Info
}

func (r ProcessRequester) Name() RequesterName  { return processName(r.Info) }
func (r SSHAgentRequester) Name() RequesterName { return processName(r.Info) }
func (r RemoteRequester) Name() RequesterName   { return RequesterName(r.Client) }
func (r OtherRequester) Name() RequesterName    { return r.name }

func (ProcessRequester) kind() RequesterKind  { return RequesterProcess }
func (SSHAgentRequester) kind() RequesterKind { return RequesterSSHAgent }
func (RemoteRequester) kind() RequesterKind   { return RequesterRemote }
func (r OtherRequester) kind() RequesterKind  { return r.Kind }

func (r ProcessRequester) Subject(word func(procutil.Process) string) string {
	return processSubject(r.Info, word)
}

func (r SSHAgentRequester) Subject(word func(procutil.Process) string) string {
	return processSubject(r.Info, word)
}

// Returns the invoker's process name, or the systemd unit when there is none.
func processName(i sender.Info) RequesterName {
	if name := i.InvokerName(); name != "" {
		return RequesterName(name)
	}
	return RequesterName(i.SystemdUnit)
}

// Returns a local process's chain with each process written by word, nearest
// first, or its name when there is no chain.
func processSubject(i sender.Info, word func(procutil.Process) string) string {
	if len(i.ProcessChain) == 0 {
		return string(processName(i))
	}
	return procutil.JoinChain(i.ProcessChain, word)
}

func (r RemoteRequester) Subject(func(procutil.Process) string) string { return string(r.Name()) }
func (r OtherRequester) Subject(func(procutil.Process) string) string  { return string(r.Name()) }

// A client that the daemon could not identify comes back as ClientLocal.
func (r ProcessRequester) senderInfo() SenderInfo {
	return SenderInfo{Info: r.Info, Client: ClientLocal}
}

func (r SSHAgentRequester) senderInfo() SenderInfo {
	return SenderInfo{Info: r.Info, Client: ClientSSHAgent}
}

func (r RemoteRequester) senderInfo() SenderInfo {
	return SenderInfo{Info: r.Info, Client: r.Client}
}

func (r OtherRequester) senderInfo() SenderInfo {
	return SenderInfo{Info: r.Info, Client: ClientUnknown}
}

// Returns the requester that the sender's client makes it. Every client but
// the local, SSH agent and unknown ones is a remote host (ADR 0003).
func (s SenderInfo) Requester() Requester {
	switch s.Client {
	case ClientLocal, ClientUnknown:
		return Requester{ProcessRequester{s.Info}}
	case ClientSSHAgent:
		return Requester{SSHAgentRequester{s.Info}}
	}
	return Requester{RemoteRequester{Client: s.Client, Info: s.Info}}
}

// Returns the variant. The zero value's is an empty ProcessRequester.
func (r Requester) Variant() RequesterVariant {
	if r.variant == nil {
		return ProcessRequester{}
	}
	return r.variant
}

// Returns the sender that SenderInfo.Requester was given, without its bus
// claim. A sender with ClientUnknown comes back with ClientLocal.
func (r Requester) SenderInfo() SenderInfo { return r.Variant().senderInfo() }

// Returns what the requester's bus reported about its process.
func (r Requester) Info() sender.Info { return r.Variant().senderInfo().Info }

// Returns the requester's name, which is empty for the zero value.
func (r Requester) Name() RequesterName { return r.Variant().Name() }

// Returns the requester's subject, as RequesterVariant.Subject writes it. It
// is empty for the zero value.
func (r Requester) Subject(word func(procutil.Process) string) string {
	return r.Variant().Subject(word)
}

// Returns which variant the requester is.
func (r Requester) Kind() RequesterKind { return r.Variant().kind() }

// The JSON form of a Requester: the sender's fields, beside the variant's kind
// and its name.
type requesterWire struct {
	Kind RequesterKind `json:"type"`
	Name RequesterName `json:"name"`
	sender.Info
}

func (r Requester) MarshalJSON() ([]byte, error) {
	v := r.Variant()
	return json.Marshal(requesterWire{Kind: v.kind(), Name: v.Name(), Info: v.senderInfo().Info})
}

// Decodes a type that this build does not know as an OtherRequester.
func (r *Requester) UnmarshalJSON(data []byte) error {
	var w requesterWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	switch w.Kind {
	case RequesterProcess:
		*r = Requester{ProcessRequester{w.Info}}
	case RequesterSSHAgent:
		*r = Requester{SSHAgentRequester{w.Info}}
	case RequesterRemote:
		*r = Requester{RemoteRequester{Client: ClientName(w.Name), Info: w.Info}}
	default:
		*r = Requester{OtherRequester{Kind: w.Kind, name: w.Name, Info: w.Info}}
	}
	return nil
}
