// Package approval manages pending secret access requests requiring user approval.
package approval

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The way a request came in: a bus, the SSH agent socket or a remote. Trust
// rules match on it.
type ClientName string

// Client names the dispatcher gives its own clients. No forwarded bus may take one.
const (
	// The session bus, and the local API socket that the gpg-sign thin client uses.
	ClientLocal ClientName = "local"
	// The SSH agent socket.
	ClientSSHAgent ClientName = "ssh-agent"
	// A request that came over a connection with no unix peer, such as one to the
	// API's TCP listener.
	ClientUnknown ClientName = "unknown"
)

// Returns the client name of the bus forwarded through the given socket, as
// unixsock.Path.Name reads it. Errors when that name is empty or one the
// dispatcher reserves.
func ClientFromSocket(socket unixsock.Path) (ClientName, error) {
	name := ClientName(socket.Name())
	if name == "" {
		return "", fmt.Errorf("socket %s has no client name", socket)
	}
	if slices.Contains([]ClientName{ClientLocal, ClientSSHAgent, ClientUnknown}, name) {
		return "", fmt.Errorf("socket %s takes the reserved client name %q", socket, name)
	}
	return name, nil
}

// A remote's name. It is a slug, since it names the remote's socket files
// (ADR 0011, ADR 0014).
type RemoteName string

// Returns the approval client that every request from the remote is filed
// under (ADR 0011).
func (n RemoteName) Client() ClientName { return ClientName("remote:" + n) }

func (n *RemoteName) UnmarshalText(text []byte) (err error) {
	*n, err = strs.ParseSlug[RemoteName]("remote name", string(text))
	return err
}

// Reports whether anything on this machine describes the sender's process. A
// sender on a forwarded bus has neither a process chain nor a unit.
func (s SenderInfo) hasLocalProcess() bool {
	return len(s.ProcessChain) > 0 || s.SystemdUnit != ""
}

// The name of a repository's top-level directory, as the gpg thin client
// reports it (ADR 0008).
type RepoName string

// An app whose git signing requests are approved without a prompt (ADR 0005).
// An optional field that is left empty does not narrow the match.
type TrustedSigner struct {
	// The app that starts the commit, such as an editor or a deploy script. It may
	// be anywhere in the requester's process chain, above git (ADR 0005).
	ExePath procutil.Path `yaml:"exe_path" json:"exe_path"`
	// The key stays repo_path, so existing config files still load
	// (TRUST-RULES.md, "Trusted signers").
	RepoName RepoName `yaml:"repo_path,omitempty" json:"repo_path,omitempty"`
	// A prefix that every staged file must have, relative to the repository's
	// top level. A signer with one matches only commits, so a tag or a push
	// certificate gets a prompt (ADR 0008).
	FilePrefix RepoPath `yaml:"file_prefix,omitempty" json:"file_prefix,omitempty"`
}

// Errors when ExePath is empty.
func (s TrustedSigner) Validate() error {
	if s.ExePath == "" {
		return errors.New("exe_path is required")
	}
	return nil
}

func (s TrustedSigner) matches(chain []procutil.Process, repoName RepoName, signed SignedPayload) bool {
	if !chainHasExe(chain, func(exe procutil.Path) bool { return exe == s.ExePath }) {
		return false
	}
	if s.RepoName != "" && repoName != s.RepoName {
		return false
	}
	if s.FilePrefix == "" {
		return true
	}
	return signed.stagedUnder(s.FilePrefix)
}

// Reports whether some process in the chain has an executable that satisfies
// the given predicate.
func chainHasExe(chain []procutil.Process, match func(procutil.Path) bool) bool {
	return slices.ContainsFunc(chain, func(p procutil.Process) bool {
		exe, ok := p.ExePath()
		return ok && match(exe)
	})
}

// Selects requests by the processes in the sender's chain. Only Exe and Unit
// are authoritative (ADR 0005). An omitted field constrains nothing, but no
// ProcessMatcher matches a sender without a local process (ADR 0005).
type ProcessMatcher struct {
	// The process that sent the request must have this /proc/PID/exe. A rule
	// that an approval makes names it (ADR 0004).
	Invoker Glob `yaml:"invoker,omitempty" json:"invoker,omitzero"`
	// A process anywhere in the chain must have a matching /proc/PID/exe (ADR 0005).
	Exe Glob `yaml:"exe,omitempty" json:"exe,omitzero"`
	// A process anywhere in the chain must have a matching comm. A process sets
	// its own comm, so this field is advisory (ADR 0005).
	Name Glob `yaml:"name,omitempty" json:"name,omitzero"`
	// A process anywhere in the chain must have a command-line argument that
	// matches. A process can rewrite its own argv, so this field is advisory
	// (ADR 0005).
	Args Glob `yaml:"args,omitempty" json:"args,omitzero"`
	// A process anywhere in the chain must have a matching working directory
	// (ADR 0005).
	CWD Glob `yaml:"cwd,omitempty" json:"cwd,omitzero"`
	// The caller's systemd unit must match. systemd resolves the unit, so the
	// caller cannot forge it (ADR 0005).
	Unit Glob `yaml:"unit,omitempty" json:"unit,omitzero"`
}

func (pm *ProcessMatcher) matches(senderInfo SenderInfo) bool {
	if !senderInfo.hasLocalProcess() {
		return false
	}

	if !pm.Invoker.IsZero() {
		exe, ok := senderInfo.invokerExe()
		if !ok || !pm.Invoker.Matches(string(exe)) {
			return false
		}
	}
	chain := senderInfo.ProcessChain
	if !pm.Exe.IsZero() && !chainHasExe(chain, func(exe procutil.Path) bool { return pm.Exe.Matches(string(exe)) }) {
		return false
	}
	if !pm.Name.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		return pm.Name.Matches(string(p.Name))
	}) {
		return false
	}
	if !pm.Args.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		return slices.ContainsFunc(p.Args, pm.Args.Matches)
	}) {
		return false
	}
	if !pm.CWD.IsZero() && !slices.ContainsFunc(chain, func(p procutil.Process) bool {
		cwd, ok := p.CWDPath()
		return ok && pm.CWD.Matches(string(cwd))
	}) {
		return false
	}
	if !pm.Unit.IsZero() && !pm.Unit.Matches(string(senderInfo.SystemdUnit)) {
		return false
	}
	return true
}

// The sender of a request, which rules match against (ADR 0005).
type SenderInfo struct {
	sender.Info
	// The client the request came through.
	Client ClientName
	// True if the request came through the gpg-sign thin client (ADR 0008).
	PeerTrusted bool
	// The claim of the bus the sender is on, which ClientClaim.Sender sets.
	claim claimGen
}
