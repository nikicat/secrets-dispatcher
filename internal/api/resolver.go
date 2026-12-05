package api

import (
	"log/slog"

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

// Approves the pending request with the given ID. A gpg_sign request is approved with gpg's
// result, failure included. Errors with approval.ErrNotFound when no request
// with that id is pending.
func (r *Resolver) Approve(id approval.RequestID) error {
	pending, ok := r.Manager.GetPending(id)
	if !ok {
		return approval.ErrNotFound
	}

	if sign, ok := pending.GPGSign(); ok {
		_, err := r.approveGPGSign(id, sign)
		return err
	}

	return r.Manager.Approve(id)
}

// Denies the pending request with the given ID.
func (r *Resolver) Deny(id approval.RequestID) error {
	return r.Manager.Deny(id)
}

// Adds an auto-approve rule made from the cancelled request with the given ID,
// as approval.Manager.AddRuleFromCancelled does, with the same errors. Only a
// cancelled request earns a rule this way (ADR 0004).
func (r *Resolver) AddRuleFromCancelled(requestID approval.RequestID) error {
	return r.Manager.AddRuleFromCancelled(requestID)
}

// Approves the pending request with the given ID and adds an auto-approve
// rule, as Manager.ApproveAndAutoApprove does, with the same errors. A gpg_sign
// request is approved with gpg's result, and a failed signature earns no rule
// (ADR 0004).
func (r *Resolver) ApproveAndAutoApprove(id approval.RequestID) error {
	pending, ok := r.Manager.GetPending(id)
	if !ok {
		return approval.ErrNotFound
	}

	if sign, ok := pending.GPGSign(); ok {
		scope, err := pending.AutoApproveScope()
		if err != nil {
			return err
		}
		res, err := r.approveGPGSign(id, sign)
		if err != nil || !res.Succeeded() {
			return err
		}
		r.Manager.AddAutoApproveRule(scope, pending.SenderInfo.InvokerName())
		return nil
	}

	return r.Manager.ApproveAndAutoApprove(id)
}

// Signs the given object with the real gpg, and reports a slow gpg as
// proxy.WithSlowNotify does for the given call.
func (r *Resolver) signGPG(sign *approval.GPGSignInfo, call proxy.UpstreamCallContext) approval.GPGResult {
	return proxy.WithSlowNotify(r.SlowUpstream, call, func() approval.GPGResult {
		return r.GPGRunner.Sign(sign.KeyID, sign.SignedObject())
	})
}

// Signs the given gpg_sign request, pending as id, with the real gpg, and
// approves it with what the daemon got, failure included. Returns that result.
// Errors as Manager.ApproveGPGSign does.
func (r *Resolver) approveGPGSign(id approval.RequestID, req approval.GPGSignRequest) (approval.GPGResult, error) {
	res := r.signGPG(req.Sign, proxy.PromptedCall(req.Info()))
	if !res.Succeeded() {
		slog.Error("gpg signing failed", "gpg", res)
	}
	return res, r.Manager.ApproveGPGSign(id, res)
}
