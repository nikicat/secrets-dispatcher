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

// Returns how a process of a chain is written: its name, followed by its PID in
// brackets when showPIDs is true.
func processWord(showPIDs bool) func(procutil.Process) string {
	if showPIDs {
		return procutil.Process.String
	}
	return func(p procutil.Process) string { return string(p.Name) }
}

// Returns the process chain escaped for a notification body (ADR 0007), each
// process written by processWord.
func formatProcessChain(chain []procutil.Process, showPIDs bool) string {
	return escapeMarkup(procutil.JoinChain(chain, processWord(showPIDs)))
}

// Returns the request's notification body in markup, laid out as ADR 0021 says.
// Every value in it is escaped (ADR 0007).
func (h *Handler) formatBody(req *approval.Request) string {
	subject := req.SenderInfo.Requester().Subject(processWord(h.showPIDs))
	head := strs.JoinNonEmpty(" · ", escapeMarkup(subject), escapeMarkup(req.Payload.Target().String()))
	body := "<b>" + head + "</b>"
	if description := req.Payload.Description(); !description.IsZero() {
		body += "\n" + escapeMarkup(description.String())
	}
	return body
}
