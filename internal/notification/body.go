package notification

import (
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// Escapes &, < and >, the characters special in a notification body, and
// leaves quotes alone (ADR 0007).
var markupEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func escapeMarkup(s string) string {
	return markupEscaper.Replace(s)
}

func processName(p procutil.Process) string { return string(p.Name) }

// Returns the request's notification body in markup, laid out as ADR 0021 says.
// Every value in it is escaped (ADR 0007).
func (h *Handler) formatBody(req *approval.Request) string {
	word := processName
	if h.showPIDs {
		word = procutil.Process.String
	}
	subject := req.SenderInfo.Requester().Subject(word)
	head := strs.JoinNonEmpty(" · ", escapeMarkup(subject), escapeMarkup(req.Payload.Target().String()))
	body := "<b>" + head + "</b>"
	if description := req.Payload.Description(); !description.IsZero() {
		body += "\n" + escapeMarkup(description.String())
	}
	return body
}
