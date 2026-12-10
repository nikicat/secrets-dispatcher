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
	manager        *approval.Manager
	signer         *GPGSigner
	clientProvider ClientProvider
	chains         sender.ChainReader
	auth           *Auth
}

func NewHandlers(cfg ServerConfig, provider ClientProvider) *Handlers {
	return &Handlers{
		manager:        cfg.Manager,
		signer:         NewGPGSigner(cfg.Manager, cfg.SlowCalls),
		clientProvider: provider,
		auth:           cfg.Auth,
		chains:         cfg.Chains,
	}
}

func (h *Handlers) HandleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, StatusResponse{
		Running:      true,
		Clients:      h.clientProvider.Clients(),
		PendingCount: h.manager.PendingCount(),
	})
}

func (h *Handlers) HandlePendingList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, PendingListResponse{Requests: pendingRequests(h.manager)})
}

func (h *Handlers) HandleApprove(w http.ResponseWriter, r *http.Request) {
	h.resolvePending(w, r, approval.Approval, ActionApproved)
}

func (h *Handlers) HandleApproveAndAddRule(w http.ResponseWriter, r *http.Request) {
	var req ruleDurationBody
	if !decodeBody(w, r, &req) {
		return
	}
	d, ok := req.duration(w)
	if !ok {
		return
	}
	writeResolved(w, h.manager.ApproveAndAddRule(pendingID(r), h.auth.surface(r), d), ActionApproved)
}

// A request body that names the duration of the rule it makes.
type ruleDurationBody struct {
	Duration *approval.RuleDuration `json:"duration"`
}

// Returns the body's rule duration. Writes 400 and reports false when the body
// named none.
func (b ruleDurationBody) duration(w http.ResponseWriter) (approval.RuleDuration, bool) {
	if b.Duration == nil {
		writeError(w, "missing duration", http.StatusBadRequest)
		return approval.RuleDuration{}, false
	}
	return *b.Duration, true
}

func (h *Handlers) HandleDeny(w http.ResponseWriter, r *http.Request) {
	h.resolvePending(w, r, approval.Denial, ActionDenied)
}

func (h *Handlers) HandleCancel(w http.ResponseWriter, r *http.Request) {
	h.resolvePending(w, r, approval.Cancellation, ActionCancelled)
}

// Ends the pending request that r's path names with the decision that decide
// makes for r's surface, and writes status or the error.
func (h *Handlers) resolvePending(w http.ResponseWriter, r *http.Request, decide func(approval.Surface) approval.Decision, status ActionStatus) {
	writeResolved(w, h.manager.Decide(pendingID(r), decide(h.auth.surface(r))), status)
}

// Returns the ID of the pending request that r's path names.
func pendingID(r *http.Request) approval.RequestID {
	return approval.RequestID(r.PathValue("id"))
}

// Writes status, or the error of resolving a pending request.
func writeResolved(w http.ResponseWriter, err error, status ActionStatus) {
	if err != nil {
		writeResolveError(w, err, "request not found or expired")
		return
	}
	writeJSON(w, ActionResponse{Status: status})
}

// Writes the response for an error of the approval manager. That is 404 with
// notFound when the request or rule is gone, 422 when the request cannot earn
// a rule, and 500 otherwise.
func writeResolveError(w http.ResponseWriter, err error, notFound string) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeError(w, notFound, http.StatusNotFound)
	case errors.Is(err, approval.ErrEarnsNoRule):
		writeError(w, err.Error(), http.StatusUnprocessableEntity)
	default:
		writeError(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handlers) HandleRuleList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, h.manager.ListMadeRules())
}

// Adds the temporary rule made from the cancelled request that the body
// names, for the body's duration.
func (h *Handlers) HandleRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RequestID approval.RequestID `json:"request_id"`
		ruleDurationBody
	}
	if !decodeBody(w, r, &req) {
		return
	}
	d, ok := req.duration(w)
	if !ok {
		return
	}
	if err := h.manager.AddRuleFromCancelled(req.RequestID, d); err != nil {
		writeResolveError(w, err, "cancelled request not found")
		return
	}
	writeJSON(w, ActionResponse{Status: ActionCreated})
}

func (h *Handlers) HandleRuleDelete(w http.ResponseWriter, r *http.Request) {
	if err := h.manager.RemoveRule(approval.RuleID(r.PathValue("id"))); err != nil {
		writeResolveError(w, err, "rule not found")
		return
	}
	writeJSON(w, ActionResponse{Status: ActionDeleted})
}

func (h *Handlers) HandleLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, HistoryResponse{Entries: historyEntries(h.manager)})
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
