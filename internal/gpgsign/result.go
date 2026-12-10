package gpgsign

import (
	"fmt"
	"io"
	"log/slog"
)

// What the daemon got for one approved gpg_sign request: gpg's output
// (Ran), or why gpg did not run (NotRun).
type Result interface {
	// Checks whether gpg ran and produced a signature.
	Succeeded() bool
	// Writes what git reads from gpg (ADR 0008): the status lines to stderr
	// and, on success, the signature to stdout. Returns the exit status for
	// git.
	ForGit(stdout, stderr io.Writer) int
	// Returns the result as messages carry it.
	JSON() ResultJSON
	slog.LogValuer
	isResult()
}

var (
	_ Result = Ran{}
	_ Result = NotRun{}
)

// What gpg produced when it ran.
type Ran struct {
	Signature []byte
	Status    []byte
	// gpg's own exit code.
	ExitCode int
}

func (r Ran) Succeeded() bool { return r.ExitCode == 0 }

func (r Ran) ForGit(stdout, stderr io.Writer) int {
	stderr.Write(r.Status) //nolint:errcheck
	if r.Succeeded() {
		stdout.Write(r.Signature) //nolint:errcheck
	}
	return r.ExitCode
}

func (r Ran) JSON() ResultJSON {
	return ResultJSON{Signature: r.Signature, Status: r.Status, ExitCode: &r.ExitCode}
}

func (r Ran) LogValue() slog.Value { return slog.IntValue(r.ExitCode) }

func (Ran) isResult() {}

// Why the daemon could not run gpg.
type NotRunReason string

const (
	NotFound   NotRunReason = "not_found"
	NotStarted NotRunReason = "not_started"
)

// The daemon could not run gpg.
type NotRun struct {
	Reason NotRunReason
	// What went wrong, for the daemon's log.
	Err error
}

func (NotRun) Succeeded() bool { return false }

// The exit status of a thin client that gets no signature through no fault of
// gpg's. A thin client that predates NotRun reads it as gpg's exit code.
const notRunExitStatus = 2

func (r NotRun) ForGit(_, stderr io.Writer) int {
	fmt.Fprintf(stderr, "[secrets-dispatcher] the daemon could not run gpg: %s\n", r.Reason)
	return notRunExitStatus
}

func (r NotRun) JSON() ResultJSON {
	code := notRunExitStatus
	return ResultJSON{NotRun: r.Reason, ExitCode: &code}
}

func (r NotRun) LogValue() slog.Value {
	return slog.GroupValue(slog.String("not_run", string(r.Reason)), slog.Any("error", r.Err))
}

func (NotRun) isResult() {}

// A Result as messages carry it, flat so that it sits beside a message's
// other fields. ExitCode is set exactly when the message carries a result.
type ResultJSON struct {
	Signature []byte       `json:"signature,omitempty"`
	Status    []byte       `json:"gpg_status,omitempty"`
	ExitCode  *int         `json:"exit_code,omitempty"`
	NotRun    NotRunReason `json:"not_run,omitempty"`
}

// Returns the result that j carries, or false when it carries none.
func (j ResultJSON) Result() (Result, bool) {
	switch {
	case j.ExitCode == nil:
		return nil, false
	case j.NotRun != "":
		return NotRun{Reason: j.NotRun}, true
	}
	return Ran{Signature: j.Signature, Status: j.Status, ExitCode: *j.ExitCode}, true
}
