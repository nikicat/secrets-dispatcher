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
	forGit(stdout, stderr io.Writer) ExitStatus
	// Returns the result in a SignOutcome's wire form.
	json() resultJSON
	// Returns the result with gpg's buffered output. A Ran keeps the signature
	// only when it succeeded.
	withOutput(signature, status []byte) Result
	slog.LogValuer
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

func (r Ran) forGit(stdout, stderr io.Writer) ExitStatus {
	stderr.Write(r.Status) //nolint:errcheck
	if r.Succeeded() {
		stdout.Write(r.Signature) //nolint:errcheck
	}
	return ExitStatus(r.ExitCode)
}

func (r Ran) json() resultJSON {
	return resultJSON{Signature: r.Signature, Status: r.Status, ExitCode: &r.ExitCode}
}

func (r Ran) withOutput(signature, status []byte) Result {
	r.Status = status
	if r.Succeeded() {
		r.Signature = signature
	}
	return r
}

func (r Ran) LogValue() slog.Value { return slog.IntValue(r.ExitCode) }

// Why gpg could not run.
type NotRunReason string

const (
	NotFound   NotRunReason = "not_found"
	NotStarted NotRunReason = "not_started"
)

type NotRun struct {
	Reason NotRunReason
	// The cause. It stays in the process that tried to run gpg.
	Err error
}

func (NotRun) Succeeded() bool { return false }

func (r NotRun) forGit(_, stderr io.Writer) ExitStatus {
	fmt.Fprintf(stderr, stderrPrefix+"could not run gpg: %s\n", r.Reason)
	return exitSystemError
}

func (r NotRun) json() resultJSON {
	// A thin client that predates NotRun reads this as gpg's exit code.
	code := int(exitSystemError)
	return resultJSON{NotRun: r.Reason, ExitCode: &code}
}

func (r NotRun) withOutput(_, _ []byte) Result { return r }

func (r NotRun) LogValue() slog.Value {
	return slog.GroupValue(slog.String("not_run", string(r.Reason)), slog.Any("error", r.Err))
}

// The wire form of a Result, which a SignOutcome's wire form embeds. ExitCode is
// set exactly when the outcome carries a result.
type resultJSON struct {
	Signature []byte       `json:"signature,omitempty"`
	Status    []byte       `json:"gpg_status,omitempty"`
	ExitCode  *int         `json:"exit_code,omitempty"`
	NotRun    NotRunReason `json:"not_run,omitempty"`
}

// Returns the result that j carries, or false when it carries none.
func (j resultJSON) Result() (Result, bool) {
	switch {
	case j.ExitCode == nil:
		return nil, false
	case j.NotRun != "":
		return NotRun{Reason: j.NotRun}, true
	}
	return Ran{Signature: j.Signature, Status: j.Status, ExitCode: *j.ExitCode}, true
}
