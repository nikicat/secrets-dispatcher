package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

type GPGRunner interface {
	// Returns what gpg produced when it signed the object with the given key,
	// or why it could not run. A gpg that runs and fails is a GPGRan.
	Sign(keyID approval.GPGKeyID, obj approval.SignedObject) approval.GPGResult
}

// Runs the first gpg in PATH that is not this binary.
type defaultGPGRunner struct{}

var _ GPGRunner = (*defaultGPGRunner)(nil)

// Runs gpg with the flags that ADR 0008 records.
func (d *defaultGPGRunner) Sign(keyID approval.GPGKeyID, obj approval.SignedObject) approval.GPGResult {
	gpgPath, err := gpgsign.FindRealGPG()
	if err != nil {
		return approval.GPGNotRun{Reason: approval.GPGNotFound, Err: err}
	}
	cmd := exec.Command(gpgPath, "--status-fd=2", "-bsau", string(keyID))
	cmd.Stdin = bytes.NewReader(obj)
	// The signature and the status lines go to separate buffers, since status
	// lines mixed into stdout would corrupt the signature.
	var sigBuf, statusBuf bytes.Buffer
	cmd.Stdout = &sigBuf
	cmd.Stderr = &statusBuf
	err = cmd.Run()
	res := approval.GPGRan{Status: statusBuf.Bytes()}
	if err != nil {
		exitErr, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			return approval.GPGNotRun{Reason: approval.GPGNotStarted, Err: err}
		}
		res.ExitCode = exitErr.ExitCode()
	}
	if res.Succeeded() {
		res.Signature = sigBuf.Bytes()
	}
	return res
}

// Signs git's objects that the Manager approves (ADR 0008).
type GPGSigner struct {
	manager   *approval.Manager
	gpg       GPGRunner
	slowCalls proxy.SlowCallNotifier
}

// Returns a signer that runs the system's gpg, and reports a slow gpg through
// slowCalls.
func NewGPGSigner(manager *approval.Manager, slowCalls proxy.SlowCallNotifier) *GPGSigner {
	return &GPGSigner{manager: manager, gpg: &defaultGPGRunner{}, slowCalls: slowCalls}
}

// Returns how the request ended. An approved request is signed and carries
// gpg's result, failure included. A failed signature removes the made rule
// that matches the request, since it would approve retries that fail the same
// way (ADR 0004). Ending ctx cancels a request that waits for the user.
func (s *GPGSigner) sign(ctx context.Context, req approval.GPGSignRequest) gpgsign.SignOutcome {
	// The error restates the resolution.
	entry, _ := s.manager.Verdict(ctx, req.Info())
	res := entry.Decision.Resolution()
	if !res.Approves() {
		return gpgsign.Unsigned(res)
	}
	call := proxy.RequestCall(req.Info())
	if entry.Decision.EndsPending() {
		call = proxy.PromptedCall(req.Info())
	}
	gpg := s.slowCalls.Run(call, func() approval.GPGResult {
		return s.gpg.Sign(req.Sign.KeyID, req.Sign.SignedObject())
	})
	if !gpg.Succeeded() {
		slog.Error("gpg signing failed", entry.Request.ID.LogAttr(), "gpg", gpg, req.LogAttrs())
		if rule, ok := s.manager.CheckApprovalRules(req.Info()); ok {
			s.manager.RemoveRule(rule.ID) //nolint:errcheck // removed meanwhile is fine
		}
	}
	return gpgsign.Signed(res, gpg)
}

// Answers a gpg-sign request from sender with how it ended, as sign says. A
// dropped connection cancels it. Errors as decodeSignRequest does.
func (s *GPGSigner) serve(w http.ResponseWriter, r *http.Request, sender approval.SenderInfo) {
	sign, ok := decodeSignRequest(w, r)
	if !ok {
		return
	}
	writeJSON(w, s.sign(r.Context(), approval.GPGSignRequest{Sign: sign, Sender: sender}))
}

// Answers a local gpg-sign request as GPGSigner.serve does.
func (h *Handlers) HandleGPGSignRequest(w http.ResponseWriter, r *http.Request) {
	h.signer.serve(w, r, resolvePeerInfo(r.Context(), h.chains))
}

// Decodes a gpg-sign request body. Errors as decodeBody does, and with 400
// when the body has no gpg_sign_info.
func decodeSignRequest(w http.ResponseWriter, r *http.Request) (*approval.GPGSignInfo, bool) {
	var body gpgsign.SignRequest
	if !decodeBody(w, r, &body) {
		return nil, false
	}
	if body.GPGSignInfo == nil {
		writeError(w, "gpg_sign_info is required", http.StatusBadRequest)
		return nil, false
	}
	return body.GPGSignInfo, true
}
