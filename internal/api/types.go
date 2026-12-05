package api

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

// The body of GET /api/v1/status.
type StatusResponse struct {
	Running      bool               `json:"running"`
	Clients      []proxy.ClientInfo `json:"clients"`
	PendingCount int                `json:"pending_count"`
}

// The body of GET /api/v1/pending.
type PendingListResponse = PendingList[approval.Payload]

// The body of GET /api/v1/pending, with each request's data as D.
type PendingList[D any] struct {
	Requests []Pending[D] `json:"requests"`
}

// A request as the API sends it in a History entry, in the model of ADR 0016.
// Pending adds what only a pending request has. D holds the data: the daemon
// has it as approval.Payload, and a client that only passes it on keeps it as
// json.RawMessage, which also holds the data of a type it does not know.
type Record[D any] struct {
	ID        approval.RequestID   `json:"id"`
	CreatedAt time.Time            `json:"created_at"`
	Type      approval.RequestType `json:"type"`
	Requester approval.Requester   `json:"requester"`
	// One line of plain text that describes the request.
	Summary string `json:"summary"`
	// Plain text that describes the request in full.
	Description string `json:"description"`
	// The payload of Type (ADR 0015).
	Data    D                 `json:"data"`
	Choices []approval.Choice `json:"choices"`
}

type RequestRecord = Record[approval.Payload]

// Returns the request as the API sends it.
func convertRequest(req *approval.Request) RequestRecord {
	return RequestRecord{
		ID:          req.ID,
		CreatedAt:   req.CreatedAt,
		Type:        req.Type(),
		Requester:   req.SenderInfo.Requester(),
		Summary:     req.Payload.Summary(),
		Description: req.Payload.Description(),
		Data:        req.Payload,
		Choices:     req.Choices(),
	}
}

// Returns the request that convertRequest was given, with the sender that
// approval.Requester.SenderInfo returns. Summary, Description and Choices are
// ignored, since convertRequest derives them.
func requestOf(r RequestRecord) *approval.Request {
	return &approval.Request{
		ID:         r.ID,
		CreatedAt:  r.CreatedAt,
		SenderInfo: r.Requester.SenderInfo(),
		Payload:    r.Data,
	}
}

// The payload decoders by request type.
var payloadDecoders = map[approval.RequestType]func([]byte) (approval.Payload, error){
	approval.RequestTypeGetSecret: decodePayload[approval.GetSecretPayload],
	approval.RequestTypeUnlock:    decodePayload[approval.UnlockPayload],
	approval.RequestTypeWrite:     decodePayload[approval.WritePayload],
	approval.RequestTypeDelete:    decodePayload[approval.DeletePayload],
	approval.RequestTypeSearch:    decodePayload[approval.SearchPayload],
	approval.RequestTypeSSHSign:   decodePayload[approval.SSHSignPayload],
	approval.RequestTypeGPGSign:   decodePayload[*approval.GPGSignInfo],
}

func decodePayload[P approval.Payload](data []byte) (approval.Payload, error) {
	var p P
	err := json.Unmarshal(data, &p)
	return p, err
}

// Decodes the data into D. An approval.Payload is decoded as the record's type
// says, and errors when the type is unknown or the data does not decode as that
// type's payload.
func (r *Record[D]) UnmarshalJSON(data []byte) error {
	type plain Record[D]
	w := struct {
		*plain
		Data json.RawMessage `json:"data"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	payload, ok := any(&r.Data).(*approval.Payload)
	if !ok {
		return json.Unmarshal(w.Data, &r.Data)
	}
	decode, ok := payloadDecoders[r.Type]
	if !ok {
		return fmt.Errorf("unknown request type %q", r.Type)
	}
	p, err := decode(w.Data)
	if err != nil {
		return fmt.Errorf("data of a %s request: %w", r.Type, err)
	}
	*payload = p
	return nil
}

// A pending request as the API sends it.
type Pending[D any] struct {
	Record[D]
	ExpiresAt time.Time `json:"expires_at"`
}

type PendingRequest = Pending[approval.Payload]

// Decodes the record as Record.UnmarshalJSON does, which would otherwise take
// the whole decode and drop ExpiresAt.
func (p *Pending[D]) UnmarshalJSON(data []byte) error {
	var expiry struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &expiry); err != nil {
		return err
	}
	p.ExpiresAt = expiry.ExpiresAt
	return json.Unmarshal(data, &p.Record)
}

// Returns the pending request as the API sends it.
func convertPending(p approval.Pending) PendingRequest {
	return PendingRequest{Record: convertRequest(p.Request), ExpiresAt: p.ExpiresAt}
}

// A trust rule as the API sends it, with Client set to the glob the rule
// matches clients with, the default included.
type TrustRule struct {
	approval.TrustRule
	Client approval.Glob `json:"client"`
}

func convertTrustRule(rule approval.TrustRule) TrustRule {
	return TrustRule{TrustRule: rule, Client: rule.ClientGlob()}
}

// The outcome that an endpoint acting on the daemon's state reports.
type ActionStatus string

const (
	ActionApproved      ActionStatus = "approved"
	ActionDenied        ActionStatus = "denied"
	ActionCancelled     ActionStatus = "cancelled"
	ActionCreated       ActionStatus = "created"
	ActionDeleted       ActionStatus = "deleted"
	ActionAuthenticated ActionStatus = "authenticated"
)

// The body that an endpoint acting on the daemon's state answers with.
type ActionResponse struct {
	Status ActionStatus `json:"status"`
}

// A resolved request, as the API sends it.
type History[D any] struct {
	Request    Record[D]           `json:"request"`
	Resolution approval.Resolution `json:"resolution"`
	ResolvedAt time.Time           `json:"resolved_at"`
}

type HistoryEntry = History[approval.Payload]

// Returns the entry as the API sends it.
func convertHistoryEntry(entry approval.HistoryEntry) HistoryEntry {
	return HistoryEntry{
		Request:    convertRequest(entry.Request),
		Resolution: entry.Resolution,
		ResolvedAt: entry.ResolvedAt,
	}
}

// Returns the entry that convertHistoryEntry was given, as requestOf returns
// its request.
func entryOf(e HistoryEntry) approval.HistoryEntry {
	return approval.HistoryEntry{Request: requestOf(e.Request), Resolution: e.Resolution, ResolvedAt: e.ResolvedAt}
}

// The body of GET /api/v1/log.
type HistoryResponse = HistoryList[approval.Payload]

// The body of GET /api/v1/log, with each request's data as D.
type HistoryList[D any] struct {
	Entries []History[D] `json:"entries"`
}

// The request body of POST /api/v1/auth.
type AuthRequest struct {
	Token string `json:"token"`
}
