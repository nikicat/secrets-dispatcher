package gpgsign

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The process exit status of the thin client. It is gpg's own status when gpg
// ran, since git reads it as gpg's (ADR 0008).
type ExitStatus int

// Exit statuses the thin client sets itself.
const (
	exitOK          ExitStatus = 0
	exitRefused     ExitStatus = 1
	exitSystemError ExitStatus = 2
)

// How the daemon ended one request: signed, with what it got for the request
// from gpg, or ended without a signature.
type SignOutcome struct{ v signOutcome }

type signOutcome interface {
	// Writes what git reads for the outcome. Returns the process exit status.
	report() ExitStatus
	json() signOutcomeJSON
	resolution() approval.Resolution
	gpgResult() approval.GPGResult
}

// The request was approved, and the daemon ran gpg for it, or tried to.
type signed struct{ gpg approval.GPGResult }

// The request ended without approval, or was not a gpg_sign request.
type unsigned struct{ result approval.Resolution }

var (
	_ signOutcome = signed{}
	_ signOutcome = unsigned{}
)

// The wire form of a SignOutcome: the resolution, beside gpg's result when the
// request was signed.
type signOutcomeJSON struct {
	Result approval.Resolution `json:"result,omitempty"`
	approval.GPGResultJSON
}

// Returns the outcome of an approved request that the daemon signed with the
// given gpg result.
func Signed(gpg approval.GPGResult) SignOutcome { return SignOutcome{signed{gpg}} }

// Returns the outcome of a request that ended as res says, unsigned.
func Unsigned(res approval.Resolution) SignOutcome { return SignOutcome{unsigned{res}} }

// Returns how the request ended.
func (o SignOutcome) Result() approval.Resolution { return o.v.resolution() }

// Returns what the daemon got from gpg for a signed request, and nil for any
// other.
func (o SignOutcome) GPG() approval.GPGResult { return o.v.gpgResult() }

func (signed) resolution() approval.Resolution     { return approval.ResolutionApproved }
func (s signed) gpgResult() approval.GPGResult     { return s.gpg }
func (u unsigned) resolution() approval.Resolution { return u.result }
func (unsigned) gpgResult() approval.GPGResult     { return nil }

func (o SignOutcome) MarshalJSON() ([]byte, error) { return json.Marshal(o.v.json()) }

// Decodes an outcome. Errors when it carries gpg's result for a request that
// it does not approve, or approves a request without gpg's result.
func (o *SignOutcome) UnmarshalJSON(data []byte) error {
	var w signOutcomeJSON
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	gpg, ok := w.GPGResultJSON.Result()
	switch {
	case ok && !w.Result.Approves():
		return fmt.Errorf("gpg output for a request that ended %s", w.Result)
	case !ok && w.Result.Approves():
		return fmt.Errorf("%s without gpg output", w.Result)
	case ok:
		o.v = signed{gpg}
	default:
		o.v = unsigned{w.Result}
	}
	return nil
}

// Writes gpg's output for git when the request was signed, and a message on
// stderr otherwise. Returns the process exit status.
func (o SignOutcome) report() ExitStatus { return o.v.report() }

func (s signed) report() ExitStatus { return ExitStatus(s.gpg.ForGit(os.Stdout, os.Stderr)) }

func (s signed) json() signOutcomeJSON {
	return signOutcomeJSON{approval.ResolutionApproved, s.gpg.JSON()}
}

// What the thin client tells git, after "signing request", for each
// resolution that refuses the request.
var refusals = map[approval.Resolution]string{
	approval.ResolutionDenied:    "denied by user",
	approval.ResolutionCancelled: "cancelled",
	approval.ResolutionExpired:   "timed out",
	approval.ResolutionIgnored:   "ignored by a rule",
	approval.ResolutionRefused:   "refused, since no rule or user can decide it",
}

func (u unsigned) report() ExitStatus {
	msg, ok := refusals[u.result]
	if !ok {
		return systemError(fmt.Errorf("unexpected result %q from the daemon", u.result))
	}
	errorf("signing request %s", msg)
	return exitRefused
}

func (u unsigned) json() signOutcomeJSON { return signOutcomeJSON{Result: u.result} }

// Tells git on stderr why a sign request got no outcome. Returns exitRefused
// when ctx was cancelled, because the user interrupted the request, and
// exitSystemError otherwise.
func reportFailure(ctx context.Context, err error) ExitStatus {
	if ctx.Err() != nil {
		errorf("signing interrupted")
		return exitRefused
	}
	return systemError(err)
}
