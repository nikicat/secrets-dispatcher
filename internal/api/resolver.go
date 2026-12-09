package api

import (
	"log/slog"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

// Approves and denies requests, and runs gpg for an approved gpg_sign request.
type Resolver struct {
	Manager      *approval.Manager
	GPGRunner    GPGRunner
	SlowUpstream proxy.SlowUpstream
}

// Returns a resolver that runs the system's gpg.
func NewResolver(manager *approval.Manager, slowUpstream proxy.SlowUpstream) *Resolver {
	return &Resolver{
		Manager:      manager,
		GPGRunner:    &defaultGPGRunner{},
		SlowUpstream: slowUpstream,
	}
}

// Ends the pending request with the given ID with d. An approval of a gpg_sign
// request signs first and carries gpg's result, failure included. Errors with
// approval.ErrNotFound when no request with that id is pending.
func (r *Resolver) Decide(id approval.RequestID, d approval.Decision) error {
	pending, ok := r.Manager.GetPending(id)
	if !ok {
		return approval.ErrNotFound
	}

	if sign, ok := pending.GPGSign(); ok && d.Resolution() == approval.ResolutionApproved {
		_, err := r.approveGPGSign(id, sign, d)
		return err
	}

	return r.Manager.Decide(id, d)
}

// Adds a temporary rule made from the cancelled request with the given ID,
// for ttl, as approval.Manager.AddRuleFromCancelled does, with the same
// errors. Only a cancelled request earns a rule this way (ADR 0004).
func (r *Resolver) AddRuleFromCancelled(requestID approval.RequestID, ttl time.Duration) error {
	return r.Manager.AddRuleFromCancelled(requestID, ttl)
}

// Approves the pending request with the given ID and adds a temporary
// rule for ttl, as Manager.ApproveAndAddRule does, with the same errors. A
// gpg_sign request is approved with gpg's result, and a failed signature
// earns no rule (ADR 0004).
func (r *Resolver) ApproveAndAddRule(id approval.RequestID, by approval.Surface, ttl time.Duration) error {
	if err := approval.CheckRuleDuration(ttl); err != nil {
		return err
	}
	pending, ok := r.Manager.GetPending(id)
	if !ok {
		return approval.ErrNotFound
	}

	if sign, ok := pending.GPGSign(); ok {
		if !pending.HasApprovingRule() {
			return approval.ErrNoApprovingRule
		}
		res, err := r.approveGPGSign(id, sign, approval.Approval(by))
		if err != nil || !res.Succeeded() {
			return err
		}
		_, err = r.Manager.AddRuleFor(pending.Request, ttl)
		return err
	}

	return r.Manager.ApproveAndAddRule(id, by, ttl)
}

// Signs the given object with the real gpg, and reports a slow gpg as
// proxy.WithSlowNotify does for the given call.
func (r *Resolver) signGPG(sign *approval.GPGSignInfo, call proxy.UpstreamCallContext) approval.GPGResult {
	return proxy.WithSlowNotify(r.SlowUpstream, call, func() approval.GPGResult {
		return r.GPGRunner.Sign(sign.KeyID, sign.SignedObject())
	})
}

// Signs the given gpg_sign request, pending as id, with the real gpg, and
// ends it with d and what the daemon got, failure included. Returns that result.
// Errors as Manager.ApproveGPGSign does.
func (r *Resolver) approveGPGSign(id approval.RequestID, req approval.GPGSignRequest, d approval.Decision) (approval.GPGResult, error) {
	res := r.signGPG(req.Sign, proxy.PromptedCall(req.Info()))
	logGPGFailure(id, req, res)
	return res, r.Manager.ApproveGPGSign(id, res, d)
}

// Logs a failed gpg result for the given request. A success logs nothing.
func logGPGFailure(id approval.RequestID, req approval.GPGSignRequest, res approval.GPGResult) {
	if !res.Succeeded() {
		slog.Error("gpg signing failed", "request_id", id, "gpg", res, req.LogAttrs())
	}
}
