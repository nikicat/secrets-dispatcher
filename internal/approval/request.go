package approval

import (
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

type RequestType string

const (
	RequestTypeGetSecret RequestType = "get_secret"
	RequestTypeSearch    RequestType = "search"
	RequestTypeDelete    RequestType = "delete"
	RequestTypeWrite     RequestType = "write"
	RequestTypeSSHSign   RequestType = "ssh_sign"
	RequestTypeUnlock    RequestType = "unlock"
)

// What a caller knows about one request before the manager decides on it: the
// envelope and the payload of its kind (ADR 0015).
type RequestInfo struct {
	SenderInfo SenderInfo
	Payload    Payload
}

// Returns the request's type, which its payload decides.
func (info RequestInfo) Type() RequestType { return info.Payload.Type() }

// Returns the request as a gpg_sign request, or false for any other request.
func (info RequestInfo) GPGSign() (GPGSignRequest, bool) {
	sign, ok := info.Payload.(*GPGSignInfo)
	return GPGSignRequest{Sign: sign, Sender: info.SenderInfo}, ok && sign != nil
}

// Returns what a search request searches for, or false for any other request.
func (info RequestInfo) Search() (SearchPayload, bool) {
	search, ok := info.Payload.(SearchPayload)
	return search, ok
}

// Returns a new record of the request, created now.
func (info RequestInfo) newRecord() *Request {
	return &Request{
		ID:          RequestID(uuid.New().String()),
		RequestInfo: info,
		CreatedAt:   time.Now(),
	}
}

// Identifies one approval request for its whole life.
type RequestID string

// Returns the attribute that names the request in a log line.
func (id RequestID) LogAttr() slog.Attr { return slog.String("request_id", string(id)) }

// A secret access request. The Manager holds it as pending while it waits for
// the user, and History keeps it once it is settled.
type Request struct {
	ID RequestID
	RequestInfo
	CreatedAt time.Time
}

// A request that waits for the user's decision.
type Pending struct {
	*Request
	// When the request ends with ResolutionExpired, unless it ends otherwise
	// first (ADR 0004).
	ExpiresAt time.Time
}

// Checks whether the request has expired by the given time.
func (p Pending) expired(now time.Time) bool {
	return !p.ExpiresAt.After(now)
}

// A pending request as the Manager holds it. It ends exactly once, through
// Manager.end.
type pendingRequest struct {
	Pending
	// Closed when the request ends, after the outcome field is set.
	done    chan struct{}
	outcome HistoryEntry
	// Ends the request at ExpiresAt.
	expiry *time.Timer
}

type Resolution string

const (
	ResolutionApproved  Resolution = "approved"
	ResolutionDenied    Resolution = "denied"
	ResolutionExpired   Resolution = "expired"
	ResolutionCancelled Resolution = "cancelled"
	ResolutionIgnored   Resolution = "ignored"
	// A request refused unasked, since no rule or user can decide it
	// (ADR 0019).
	ResolutionRefused Resolution = "refused"
)

var resolutions = []Resolution{
	ResolutionApproved, ResolutionDenied, ResolutionExpired,
	ResolutionCancelled, ResolutionIgnored, ResolutionRefused,
}

// Checks whether the request was approved, by the user or by a rule.
func (r Resolution) Approves() bool { return r == ResolutionApproved }

// Returns nil when the resolution approves the request, ErrTimeout when the
// request expired, and ErrDenied otherwise.
func (r Resolution) err() error {
	switch {
	case r.Approves():
		return nil
	case r == ResolutionExpired:
		return ErrTimeout
	}
	return ErrDenied
}

// Errors when the text is not one of the Resolution constants.
func (r *Resolution) UnmarshalText(text []byte) error {
	v := Resolution(text)
	if !slices.Contains(resolutions, v) {
		return fmt.Errorf("unknown resolution %q", text)
	}
	*r = v
	return nil
}

type HistoryEntry struct {
	Request    *Request
	Decision   Decision
	ResolvedAt time.Time
	// Set only by ApproveGPGSign and RecordSettledGPGSign.
	gpgResult GPGResult
}

// Returns the History entry that records the request as ending now as d
// decides it.
func (r *Request) historyEntry(d Decision) HistoryEntry {
	return HistoryEntry{Request: r, Decision: d, ResolvedAt: time.Now()}
}

// Returns the request's attributes for the audit log, without its description.
func (r *Request) logAttrs() []slog.Attr {
	return []slog.Attr{
		r.ID.LogAttr(),
		slog.String("type", string(r.Type())),
		slog.String("operation", string(r.Payload.Operation())),
		slog.String("params", r.Payload.Params().String()),
		slog.String("action", r.Payload.Action().String()),
		slog.String("target", r.Payload.Target().String()),
		slog.String("requester", r.SenderInfo.Requester().Subject(procutil.Process.String)),
		slog.Any("shown", r.Payload.shown()),
	}
}

// Returns the entry's attributes for the audit log.
func (e HistoryEntry) logAttrs() []slog.Attr {
	attrs := append([]slog.Attr{e.Request.ID.LogAttr()}, e.Decision.logAttrs()...)
	return append(attrs, slog.Duration("waited", e.ResolvedAt.Sub(e.Request.CreatedAt)))
}
