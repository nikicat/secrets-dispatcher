package api

import (
	"context"
	"log/slog"
	"net"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

type connContextKey struct{}

// Stores c in the request context, for resolvePeerInfo.
func connContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connContextKey{}, c)
}

// Returns the sender behind the unix socket connection in ctx, as ClientLocal.
// Without a unix peer, the sender holds only ClientUnknown. The invoker is the
// nearest non-shell process above git, since git runs the thin client (ADR 0008).
func resolvePeerInfo(ctx context.Context, chains sender.ChainReader) approval.SenderInfo {
	c, ok := ctx.Value(connContextKey{}).(net.Conn)
	if !ok || c == nil {
		return approval.SenderInfo{Client: approval.ClientUnknown}
	}
	peer, ok := unixsock.PeerOf(c)
	if !ok {
		return approval.SenderInfo{Client: approval.ClientUnknown}
	}

	chain := chains.Chain(peer.PID)
	if slog.Default().Enabled(ctx, slog.LevelDebug) {
		slog.Debug("process chain", "chain", procutil.JoinChain(chain, procutil.Process.String))
	}

	invoker := procutil.Invoker{Name: peer.PID.Comm(), PID: peer.PID}
	if aboveGit := peer.PID.Parent().Parent(); aboveGit > 1 {
		if above, ok := aboveGit.Invoker(); ok {
			invoker = above
		}
	}

	peerExe, peerExeKnown := peer.PID.Exe()
	return approval.SenderInfo{
		Client:        approval.ClientLocal,
		ConnectionPID: new(peer.PID),
		UID:           new(peer.UID),
		Invoker:       &invoker,
		ProcessChain:  chain,
		// A peer that runs our own binary is the gpg-sign thin client (ADR 0008).
		PeerTrusted: peerExeKnown && chains.IsSelf(peerExe),
	}
}
