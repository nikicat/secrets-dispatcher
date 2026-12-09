package api

import (
	"bytes"
	"errors"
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

// Signs the request at once when its signer is trusted or a rule that an
// approval made matches it, and otherwise leaves it pending. Responds with its
// ID. Errors as decodeSignRequest does.
func (h *Handlers) HandleGPGSignRequest(w http.ResponseWriter, r *http.Request) {
	sign, ok := decodeSignRequest(w, r)
	if !ok {
		return
	}
	req := approval.GPGSignRequest{Sign: sign, Sender: resolvePeerInfo(r.Context(), h.chains)}

	if h.resolver.Manager.CheckTrustedSigner(req.Info()) {
		h.signAndRecordSettled(w, req, approval.DecisionTrustedSigner)
		return
	}
	if rule, ok := h.resolver.Manager.CheckApprovalRules(req.Info()); ok {
		h.signAndRecordSettled(w, req, rule.Decision())
		return
	}

	writeJSON(w, gpgsign.SignResponse{RequestID: h.resolver.Manager.Create(req.Info())})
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

// Signs the given request without a prompt, and records it as settled by d
// with gpg's result, failure included. Responds with its ID.
func (h *Handlers) signAndRecordSettled(w http.ResponseWriter, req approval.GPGSignRequest, d approval.Decision) {
	res := h.resolver.signGPG(req.Sign, proxy.RequestCall(req.Info()))
	id := h.resolver.Manager.RecordSettledGPGSign(req.Info(), res, d)
	logGPGFailure(id, req, res)
	writeJSON(w, gpgsign.SignResponse{RequestID: id})
}
