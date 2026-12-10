package notification

import (
	"fmt"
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

// Returns the markup header "<b>name</b>@client[pid]: " for s, with each value
// escaped. The name and the pid are left out when unknown. A request without a
// process chain is shown by the client it came from (ADR 0003).
func senderHeader(s approval.SenderInfo) string {
	client := escapeMarkup(string(s.Client))
	pid, pidKnown := s.DisplayPID()
	if name := s.DisplayName(); name != "" {
		return fmt.Sprintf("<b>%s</b>@%s[%d]: ", escapeMarkup(name), client, pid)
	}
	if pidKnown {
		return fmt.Sprintf("<b>%s</b>[%d]: ", client, pid)
	}
	return fmt.Sprintf("<b>%s</b>: ", client)
}

// Returns the request's notification body, with every value that a client
// controls escaped (ADR 0007).
func (h *Handler) formatBody(req *approval.Request) string {
	var b strings.Builder
	chain := req.SenderInfo.ProcessChain
	tag := "b"
	if len(chain) == 0 {
		b.WriteString(senderHeader(req.SenderInfo))
		tag = "i"
	}
	if headline := req.Payload.Action().On(req.Payload.Target()); headline != "" {
		fmt.Fprintf(&b, "<%s>%s</%s>", tag, escapeMarkup(headline), tag)
	}
	if description := req.Payload.Description(); !description.IsZero() {
		b.WriteByte('\n')
		b.WriteString(escapeMarkup(description.String()))
	}
	if len(chain) > 0 {
		b.WriteByte('\n')
		b.WriteString(formatProcessChain(chain, h.showPIDs))
	}
	return b.String()
}
