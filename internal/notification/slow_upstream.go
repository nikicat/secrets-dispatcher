package notification

import (
	"log/slog"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// Shows proxy.UpstreamNotifier's notifications on the desktop.
type SlowUpstreamNotifier struct {
	notifier Notifier
}

var _ proxy.UpstreamNotifier = (*SlowUpstreamNotifier)(nil)

func NewSlowUpstreamNotifier(notifier Notifier) *SlowUpstreamNotifier {
	return &SlowUpstreamNotifier{notifier: notifier}
}

func (s *SlowUpstreamNotifier) NotifySlowUpstream(req approval.RequestInfo) func() {
	id, err := s.notifier.Notify(Message{Summary: slowUpstreamTitle(req.Payload), Body: formatSlowUpstreamBody(req), Icon: "dialog-password"})
	if err != nil {
		slog.Debug("failed to send slow upstream notification", "error", err)
		return func() {}
	}

	return func() {
		if err := s.notifier.Close(id); err != nil {
			slog.Debug("failed to dismiss slow upstream notification", "error", err, "notification_id", id)
		}
	}
}

// Returns the notification title for a slow call made for a request with the
// given payload, or for a call that serves no request when it is nil.
func slowUpstreamTitle(payload approval.Payload) string {
	if payload == nil {
		return "Waiting for keyring unlock"
	}
	switch payload.Type() {
	case approval.RequestTypeGPGSign:
		return "Signing commit"
	case approval.RequestTypeSSHSign:
		return "SSH key signing"
	case approval.RequestTypeSearch:
		return "Searching keyring"
	case approval.RequestTypeUnlock:
		return "Unlocking keyring"
	default:
		return "Waiting for keyring unlock"
	}
}

// Returns the markup body of a slow upstream notification for the given
// request, which has no payload for a call that serves no request. It names
// what the request is about and its sender's process chain, with every value
// escaped (ADR 0007).
func formatSlowUpstreamBody(req approval.RequestInfo) string {
	var target string
	if req.Payload != nil {
		target = escapeMarkup(req.Payload.Target().String())
	}
	return strs.JoinNonEmpty("\n", target, escapeMarkup(procutil.JoinChain(req.SenderInfo.ProcessChain, processName)))
}
