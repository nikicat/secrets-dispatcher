package gpgsign

import (
	"context"
	"net"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// The base URL of a server reached through UnixSocketClient. Its host is a
// placeholder that the dialer ignores.
const SocketBaseURL apiclient.BaseURL = "http://localhost"

// Builds an HTTP client that sends every request to the given unix socket.
func UnixSocketClient(socketPath unixsock.Path) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return socketPath.Dial(ctx)
		},
	}}
}

// Returns a client of the daemon API over the given unix socket.
func socketAPI(socketPath unixsock.Path, credential apiclient.Credential) apiclient.Client {
	return apiclient.New(SocketBaseURL, credential, UnixSocketClient(socketPath))
}

// Sets no header, because the socket that a remote's request arrives on is the
// remote's identity (ADR 0011).
type remoteSocketIdentity struct{}

var _ apiclient.Credential = remoteSocketIdentity{}

func (remoteSocketIdentity) Authorize(http.Header) {}

// Submits the given sign info at the given path of api, and blocks until the
// request ends. Cancelling ctx cancels the request on the daemon. Errors when
// the answer does not decode, as SignOutcome.UnmarshalJSON says.
func signThrough(ctx context.Context, api apiclient.Client, path string, info *approval.GPGSignInfo) (SignOutcome, error) {
	return apiclient.PostJSON[SignRequest, SignOutcome](ctx, api, path, SignRequest{GPGSignInfo: info})
}
