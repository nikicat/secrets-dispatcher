package api

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

// StatusResponse is returned by GET /api/v1/status.
type StatusResponse struct {
	Running      bool               `json:"running"`
	Clients      []proxy.ClientInfo `json:"clients"`
	PendingCount int                `json:"pending_count"`
}

// PendingListResponse is returned by GET /api/v1/pending.
type PendingListResponse struct {
	Requests []PendingRequest `json:"requests"`
}

// A request as the API sends it in a History entry, in the model of ADR 0016.
// PendingRequest adds what only a pending request has.
type RequestRecord struct {
	ID        approval.RequestID   `json:"id"`
	CreatedAt time.Time            `json:"created_at"`
	Type      approval.RequestType `json:"type"`
	Requester approval.Requester   `json:"requester"`
	// One line of plain text that describes the request.
	Summary string `json:"summary"`
	// Plain text that describes the request in full.
	Description string `json:"description"`
	// The payload of Type (ADR 0015).
	Data    approval.Payload  `json:"data"`
	Choices []approval.Choice `json:"choices"`
}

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
// approval.Requester.SenderInfo returns, and without GPGResult, which the API
// does not send. Summary, Description and Choices are ignored, since
// convertRequest derives them.
func (r RequestRecord) request() *approval.Request {
	return &approval.Request{
		ID:        r.ID,
		CreatedAt: r.CreatedAt,
		RequestInfo: approval.RequestInfo{
			SenderInfo: r.Requester.SenderInfo(),
			Payload:    r.Data,
		},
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

// Decodes the data as the record's type says. Errors when the type is
// unknown, or the data does not decode as that type's payload.
func (r *RequestRecord) UnmarshalJSON(data []byte) error {
	type plain RequestRecord
	w := struct {
		*plain
		Data json.RawMessage `json:"data"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	decode, ok := payloadDecoders[r.Type]
	if !ok {
		return fmt.Errorf("unknown request type %q", r.Type)
	}
	p, err := decode(w.Data)
	if err != nil {
		return fmt.Errorf("data of a %s request: %w", r.Type, err)
	}
	r.Data = p
	return nil
}

type PendingRequest struct {
	RequestRecord
	ExpiresAt time.Time `json:"expires_at"`
}

// Decodes the record as RequestRecord.UnmarshalJSON does, which would
// otherwise take the whole decode and drop ExpiresAt.
func (p *PendingRequest) UnmarshalJSON(data []byte) error {
	var expiry struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &expiry); err != nil {
		return err
	}
	p.ExpiresAt = expiry.ExpiresAt
	return json.Unmarshal(data, &p.RequestRecord)
}

// Returns the pending request as the API sends it.
func convertPending(p approval.Pending) PendingRequest {
	return PendingRequest{RequestRecord: convertRequest(p.Request), ExpiresAt: p.ExpiresAt}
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

// HistoryEntry represents a resolved approval request in API responses.
type HistoryEntry struct {
	Request    RequestRecord       `json:"request"`
	Resolution approval.Resolution `json:"resolution"`
	ResolvedAt time.Time           `json:"resolved_at"`
}

// Returns the entry as the API sends it.
func convertHistoryEntry(entry approval.HistoryEntry) HistoryEntry {
	return HistoryEntry{
		Request:    convertRequest(entry.Request),
		Resolution: entry.Resolution,
		ResolvedAt: entry.ResolvedAt,
	}
}

// Returns the entry that convertHistoryEntry was given, as
// RequestRecord.request returns its request.
func (e HistoryEntry) entry() approval.HistoryEntry {
	return approval.HistoryEntry{Request: e.Request.request(), Resolution: e.Resolution, ResolvedAt: e.ResolvedAt}
}

// HistoryResponse is returned by GET /api/v1/log.
type HistoryResponse struct {
	Entries []HistoryEntry `json:"entries"`
}

// AuthRequest is the request body for POST /api/v1/auth.
type AuthRequest struct {
	Token string `json:"token"`
}
