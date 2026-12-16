package pushnotify

import (
	"testing"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/testutil/webgolden"
)

// Types each message a push carries against PushMessage in web/src/lib/types.ts.
func TestWebPushGolden(t *testing.T) {
	webgolden.Check(t, "push-golden.ts", []webgolden.Value{
		{Name: "created", TSType: "PushMessage", Value: createdMessage{ID: "req-0", Action: approval.NewAction("Post to Slack"), Target: approval.NewTargetName("#general"), Subject: "gh ← bash"}},
		{Name: "ended", TSType: "PushMessage", Value: endedMessage{ID: "req-0"}},
	})
}
