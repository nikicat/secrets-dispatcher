package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// Lists the connected clients.
type ClientProvider interface {
	Clients() []proxy.ClientInfo
}

// Serves the REST API.
type Handlers struct {
	resolver       *Resolver
	clientProvider ClientProvider
	chains         sender.ChainReader
	auth           *Auth
	testMode       bool
}

func NewHandlers(cfg ServerConfig, provider ClientProvider) *Handlers {
	return &Handlers{
		resolver:       cfg.Resolver,
		clientProvider: provider,
		auth:           cfg.Auth,
		chains:         cfg.Chains,
		testMode:       cfg.TestMode,
	}
}

func (h *Handlers) HandleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, StatusResponse{
		Running:      true,
		Clients:      h.clientProvider.Clients(),
		PendingCount: h.resolver.Manager.PendingCount(),
	})
}

func (h *Handlers) HandlePendingList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, PendingListResponse{Requests: pendingRequests(h.resolver.Manager)})
}

func (h *Handlers) HandleApprove(w http.ResponseWriter, r *http.Request) {
	resolvePending(w, r, h.resolver.Approve, ActionApproved)
}

func (h *Handlers) HandleApproveAndAutoApprove(w http.ResponseWriter, r *http.Request) {
	resolvePending(w, r, h.resolver.ApproveAndAutoApprove, ActionApproved)
}

func (h *Handlers) HandleDeny(w http.ResponseWriter, r *http.Request) {
	resolvePending(w, r, h.resolver.Deny, ActionDenied)
}

func (h *Handlers) HandleCancel(w http.ResponseWriter, r *http.Request) {
	resolvePending(w, r, h.resolver.Manager.Cancel, ActionCancelled)
}

// Runs resolve on the pending request that the path names, and writes status or
// the error.
func resolvePending(w http.ResponseWriter, r *http.Request, resolve func(approval.RequestID) error, status ActionStatus) {
	if err := resolve(approval.RequestID(r.PathValue("id"))); err != nil {
		writeResolveError(w, err, "request not found or expired")
		return
	}
	writeJSON(w, ActionResponse{Status: status})
}

// Writes the response for an error of the approval manager: 404 with notFound
// when the request or rule is gone, 422 when it cannot earn a rule, and 500
// otherwise.
func writeResolveError(w http.ResponseWriter, err error, notFound string) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeError(w, notFound, http.StatusNotFound)
	case errors.Is(err, approval.ErrNotAutoApprovable):
		writeError(w, err.Error(), http.StatusUnprocessableEntity)
	default:
		writeError(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handlers) HandleAutoApproveList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, h.resolver.Manager.ListAutoApproveRules())
}

// Adds a rule from the cancelled request that the body names.
func (h *Handlers) HandleAutoApproveCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RequestID approval.RequestID `json:"request_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := h.resolver.AddRuleFromCancelled(req.RequestID); err != nil {
		writeResolveError(w, err, "cancelled request not found")
		return
	}
	writeJSON(w, ActionResponse{Status: ActionCreated})
}

func (h *Handlers) HandleAutoApproveDelete(w http.ResponseWriter, r *http.Request) {
	if err := h.resolver.Manager.RemoveAutoApproveRule(approval.AutoApproveRuleID(r.PathValue("id"))); err != nil {
		writeResolveError(w, err, "rule not found")
		return
	}
	writeJSON(w, ActionResponse{Status: ActionDeleted})
}

func (h *Handlers) HandleLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, HistoryResponse{Entries: historyEntries(h.resolver.Manager)})
}

// Writes the given value as a 200 JSON response, or a 500 when it cannot be
// encoded.
func writeJSON(w http.ResponseWriter, v any) {
	if err := respondJSON(w, http.StatusOK, v); err != nil {
		writeError(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func writeError(w http.ResponseWriter, message string, code int) {
	respondJSON(w, code, apiclient.ErrorResponse{Error: message})
}

// Writes the given value as a JSON response with the given status code. Errors
// when the value cannot be encoded, and then writes nothing.
func respondJSON(w http.ResponseWriter, code int, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(append(body, '\n'))
	return nil
}

// The largest request body that decodeBody reads. A push certificate for many
// refs is the largest body a client sends.
const maxBodyBytes = 16 << 20

// Decodes the request's JSON body into the given value. When the body is over
// maxBodyBytes, writes a 413; when it is not valid JSON of its type, writes a
// 400 that names the decode error. Returns false after either.
func decodeBody(w http.ResponseWriter, r *http.Request, body any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeError(w, fmt.Sprintf("request body is over %d bytes", maxBodyBytes), http.StatusRequestEntityTooLarge)
		return false
	case err != nil:
		writeError(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

// Exchanges a JWT for a session cookie.
func (h *Handlers) HandleAuth(w http.ResponseWriter, r *http.Request) {
	var req AuthRequest
	if !decodeBody(w, r, &req) {
		return
	}

	if req.Token == "" {
		writeError(w, "missing token", http.StatusBadRequest)
		return
	}

	claims, err := h.auth.ValidateJWT(req.Token)
	if err != nil {
		writeError(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}

	if !h.auth.consumeJTI(jti(claims.Jti), time.Unix(claims.Exp, 0)) {
		writeError(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}

	// Set the session cookie
	if err := h.auth.SetSessionCookie(w); err != nil {
		writeError(w, "failed to create session", http.StatusInternalServerError)
		return
	}

	writeJSON(w, ActionResponse{Status: ActionAuthenticated})
}

// Adds a history entry. Answers 404 unless test mode is on.
func (h *Handlers) HandleTestInjectHistory(w http.ResponseWriter, r *http.Request) {
	if !h.testMode {
		writeError(w, "not found", http.StatusNotFound)
		return
	}

	var entry HistoryEntry
	if !decodeBody(w, r, &entry) {
		return
	}

	h.resolver.Manager.AddHistoryEntry(entryOf(entry))

	writeJSON(w, ActionResponse{Status: ActionCreated})
}
