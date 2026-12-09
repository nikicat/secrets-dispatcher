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

// Returns the process names of chain joined by " ← ", escaped for a
// notification body (ADR 0007). Each name is followed by its PID in brackets
// when showPIDs is true.
func formatProcessChain(chain []procutil.Process, showPIDs bool) string {
	names := make([]string, len(chain))
	for i, p := range chain {
		names[i] = escapeMarkup(string(p.Name))
		if showPIDs {
			names[i] += fmt.Sprintf("[%d]", p.PID)
		}
	}
	return strings.Join(names, " ← ")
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

func (h *Handler) formatBody(req *approval.Request) string {
	var b strings.Builder

	// Every value that a client controls is escaped (ADR 0007).
	writeChain := func(chain []procutil.Process) {
		if len(chain) > 0 {
			b.WriteByte('\n')
			b.WriteString(formatProcessChain(chain, h.showPIDs))
		}
	}

	writeDescription := func() {
		if description := req.Payload.Description(); description != "" {
			b.WriteByte('\n')
			b.WriteString(escapeMarkup(description))
		}
	}

	chain := req.SenderInfo.ProcessChain
	summary := req.Payload.Summary()
	if len(chain) > 0 {
		if summary != "" {
			fmt.Fprintf(&b, "<b>%s</b>", escapeMarkup(summary))
		}
		writeDescription()
		writeChain(chain)
	} else {
		b.WriteString(senderHeader(req.SenderInfo))
		if summary != "" {
			fmt.Fprintf(&b, "<i>%s</i>", escapeMarkup(summary))
		}
		writeDescription()
	}

	return b.String()
}
