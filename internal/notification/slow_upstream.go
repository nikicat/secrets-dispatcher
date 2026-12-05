package notification

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

type persistentNotifier interface {
	NotifyPersistent(title, body, icon string) (NotificationID, error)
	Close(id NotificationID) error
}

// Shows proxy.UpstreamNotifier's notifications on the desktop.
type SlowUpstreamNotifier struct {
	notifier persistentNotifier
}

func NewSlowUpstreamNotifier(notifier persistentNotifier) *SlowUpstreamNotifier {
	return &SlowUpstreamNotifier{notifier: notifier}
}

func (s *SlowUpstreamNotifier) NotifySlowUpstream(req approval.RequestInfo) func() {
	title := slowUpstreamTitle(req.Payload)
	body := formatSlowUpstreamBody(req)

	id, err := s.notifier.NotifyPersistent(title, body, "dialog-password")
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
	var summary string
	if req.Payload != nil {
		summary = escapeMarkup(req.Payload.Summary())
	}
	lines := []string{
		summary,
		formatProcessChain(req.SenderInfo.ProcessChain, false),
	}
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return l == "" }), "\n")
}
