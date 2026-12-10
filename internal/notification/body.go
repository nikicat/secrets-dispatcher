package notification

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

// Escapes &, < and >, the characters special in a notification body, and
// leaves quotes alone (ADR 0007).
var markupEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func escapeMarkup(s string) string {
	return markupEscaper.Replace(s)
}

// Returns the process chain escaped for a notification body (ADR 0007). Each
// name is followed by its PID in brackets when showPIDs is true.
func formatProcessChain(chain []procutil.Process, showPIDs bool) string {
	word := func(p procutil.Process) string { return string(p.Name) }
	if showPIDs {
		word = procutil.Process.String
	}
	return procutil.JoinChain(chain, func(p procutil.Process) string { return escapeMarkup(word(p)) })
}

// Returns who sent the request, escaped (ADR 0007): its process chain, or else
// its client as name@client[pid], with the unknown parts left out (ADR 0003).
func (h *Handler) subject(s approval.SenderInfo) string {
	if len(s.ProcessChain) > 0 {
		return formatProcessChain(s.ProcessChain, h.showPIDs)
	}
	client := escapeMarkup(string(s.Client))
	pid, pidKnown := s.DisplayPID()
	if name := s.DisplayName(); name != "" {
		return fmt.Sprintf("%s@%s[%d]", escapeMarkup(name), client, pid)
	}
	if pidKnown {
		return fmt.Sprintf("%s[%d]", client, pid)
	}
	return client
}

// Returns the request's notification body: the subject and the target in bold,
// then the description, each escaped (ADR 0007, ADR 0021).
func (h *Handler) formatBody(req *approval.Request) string {
	head := []string{h.subject(req.SenderInfo), escapeMarkup(req.Payload.Target().String())}
	body := "<b>" + strings.Join(slices.DeleteFunc(head, func(s string) bool { return s == "" }), " · ") + "</b>"
	if description := req.Payload.Description(); !description.IsZero() {
		body += "\n" + escapeMarkup(description.String())
	}
	return body
}
