package gpgsign

import (
	"context"
	"fmt"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The env var naming the forwarded remote socket that the thin client signs
// through (ADR 0011).
const remoteSocketEnv = "SECRETS_DISPATCHER_REMOTE_SOCKET"

// The route of a remote sign request.
const RemoteSignPath = "/remote/v1/gpg-sign"

// The body of a gpg-sign request, posted to RemoteSignPath and to the local
// API's /api/v1/gpg-sign/request. Both routes take the same body and answer
// with a SignOutcome, because the thin client changes only the socket it uses
// (ADR 0011).
type SignRequest struct {
	GPGSignInfo *approval.GPGSignInfo `json:"gpg_sign_info"`
}

// Submits the given sign info through the given remote socket, as signThrough
// does, errors included.
func SignRemote(ctx context.Context, socketPath unixsock.Path, info *approval.GPGSignInfo) (SignOutcome, error) {
	res, err := signThrough(ctx, socketAPI(socketPath, remoteSocketIdentity{}), RemoteSignPath, info)
	if err != nil {
		return SignOutcome{}, fmt.Errorf("remote socket %s: %w", socketPath, err)
	}
	return res, nil
}
