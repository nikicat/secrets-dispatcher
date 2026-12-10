package proxy

import (
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// What a slow upstream notification shows about one upstream call: a
// requestCall or a senderCall.
type UpstreamCallContext interface {
	// Returns the request to show. Called only once the notification fires.
	shown() approval.RequestInfo
	// Reports whether the user approved the call's request at a prompt just
	// before it, so that its slowness is no surprise.
	prompted() bool
}

var (
	_ UpstreamCallContext = requestCall{}
	_ UpstreamCallContext = senderCall{}
)

// An upstream call made for an approval request.
type requestCall struct {
	info        approval.RequestInfo
	wasPrompted bool
}

func (c requestCall) shown() approval.RequestInfo { return c.info }
func (c requestCall) prompted() bool              { return c.wasPrompted }

// An upstream call that serves no approval request, shown by its sender.
type senderCall struct {
	resolve func() approval.SenderInfo
}

func (c senderCall) shown() approval.RequestInfo {
	return approval.RequestInfo{SenderInfo: c.resolve()}
}
func (senderCall) prompted() bool { return false }

// Returns the context of an upstream call made for info that no prompt gated.
func RequestCall(info approval.RequestInfo) UpstreamCallContext {
	return requestCall{info: info}
}

// Returns the context of an upstream call made for info after the user
// approved info at a prompt.
func PromptedCall(info approval.RequestInfo) UpstreamCallContext {
	return requestCall{info: info, wasPrompted: true}
}

// Returns the context of an upstream call that serves no approval request.
// resolve is called only if the call's slow upstream notification fires.
func SenderCall(resolve func() approval.SenderInfo) UpstreamCallContext {
	return senderCall{resolve}
}

// Returns the context of an upstream call that serves no approval request, made
// for a caller whose SenderInfo is already resolved.
func ResolvedSenderCall(sender approval.SenderInfo) UpstreamCallContext {
	return senderCall{func() approval.SenderInfo { return sender }}
}

// Shows the user which caller and request a slow upstream call serves. A slow
// call is often waiting on a pinentry or keyring unlock prompt, and that prompt
// does not say which request opened it.
type UpstreamNotifier interface {
	// Shows a notification about a slow upstream call made for req, and returns a
	// function that dismisses it.
	NotifySlowUpstream(req approval.RequestInfo) func()
}

// Where to report an upstream call that outlasts Threshold.
// The zero value reports nothing.
type SlowCallNotifier struct {
	Notifier  UpstreamNotifier
	Threshold time.Duration
	// True if the calls of prompted requests are reported too.
	Always bool
}

// Reports whether a call made for ctx gets a notification once it outlasts
// Threshold.
func (s SlowCallNotifier) reports(ctx UpstreamCallContext) bool {
	return s.Notifier != nil && s.Threshold > 0 && (s.Always || !ctx.prompted())
}

// Returns fn's result. Shows a notification while fn runs past Threshold,
// unless SlowCallNotifier.reports rejects ctx. The sender of ctx is resolved
// only when that notification fires.
func (s SlowCallNotifier) Run[T any](ctx UpstreamCallContext, fn func() T) T {
	if !s.reports(ctx) {
		return fn()
	}

	done := make(chan T, 1)
	go func() {
		done <- fn()
	}()

	timer := time.NewTimer(s.Threshold)
	defer timer.Stop()

	select {
	case result := <-done:
		return result
	case <-timer.C:
		dismiss := s.Notifier.NotifySlowUpstream(ctx.shown())
		result := <-done
		dismiss()
		return result
	}
}
