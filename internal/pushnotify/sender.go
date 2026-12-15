// Package pushnotify tells subscribed browsers of requests over Web Push, as
// desktop notifications tell the local user (ADR 0025).
package pushnotify

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/delaygroup"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// The VAPID subject, which push services may contact about this sender. It
// names the project, never its user.
const subject = "https://github.com/nikicat/secrets-dispatcher"

// The size that every push is padded to, in bytes. Mozilla's push service
// refuses webpush-go's default of 4096 for Firefox for Android (HTTP 413).
const recordSize = 2048

// How long a message may take to reach every push service, and how long Close
// waits before it cancels the rounds in flight.
const sendTimeout = 30 * time.Second

// Pushes a request's created and ended messages to the live sessions'
// subscriptions. It waits for the notification delay, as a desktop
// notification does (ADR 0025).
type Sender struct {
	// Rules show only in the web UI.
	approval.IgnoreEvents

	store *websession.Store
	// The options that every push shares.
	base    webpush.Options
	delay   time.Duration
	pending *delaygroup.Group[approval.RequestID]
	rounds  *rounds
	// A request's ended round waits for its created round, so that no push
	// service gets the ended push first.
	created createdRounds
}

var _ approval.Observer = (*Sender)(nil)

func NewSender(store *websession.Store, key push.VAPIDKey, delay time.Duration) *Sender {
	return &Sender{
		store: store,
		base: webpush.Options{
			HTTPClient:      http.DefaultClient,
			Subscriber:      subject,
			VAPIDPublicKey:  string(key.PublicKey()),
			VAPIDPrivateKey: key.PrivateKeyText(),
			RecordSize:      recordSize,
		},
		delay:   delay,
		pending: delaygroup.New[approval.RequestID](),
		rounds:  newRounds(),
		created: createdRounds{done: make(map[approval.RequestID]chan struct{})},
	}
}

func (s *Sender) RequestCreated(p approval.Pending) {
	done := s.created.add(p.ID)
	s.pending.Schedule(p.ID, s.delay, func() { s.startCreated(p, done) })
}

func (s *Sender) RequestEnded(e approval.HistoryEntry) {
	if !e.Decision.EndsPending() {
		return
	}
	id := e.Request.ID
	created := s.created.take(id)
	if s.pending.Cancel(id) {
		return
	}
	s.rounds.start(func(ctx context.Context) {
		select {
		case <-created:
			s.send(ctx, endedMessage{ID: id, decision: e.Decision})
		case <-ctx.Done():
		}
	})
}

// Starts the created round of p, and closes done once it has run or will not
// run.
func (s *Sender) startCreated(p approval.Pending, done chan<- struct{}) {
	started := s.rounds.start(func(ctx context.Context) {
		defer close(done)
		s.send(ctx, newCreatedMessage(p))
	})
	if !started {
		close(done)
	}
}

// Waits for the rounds in flight, and cancels them once it has waited
// sendTimeout. Starts no more rounds.
func (s *Sender) Close() { s.rounds.close() }

// What every target of a round gets.
type outgoing struct {
	body []byte
	opts *webpush.Options
}

// Returns the push of m, with base and the message's own options.
func newOutgoing(m message, base webpush.Options) outgoing {
	body, err := json.Marshal(m)
	if err != nil {
		panic(err) // a message holds only text
	}
	base.Topic = topic(m.requestID())
	base.TTL = max(0, int(m.ttl().Seconds()))
	base.Urgency = m.urgency()
	// webpush-go appends to the body, which the pushes share.
	return outgoing{slices.Clip(body), &base}
}

// Pushes m to every push target that it does not skip.
func (s *Sender) send(ctx context.Context, m message) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	out := newOutgoing(m, s.base)
	targets, err := s.store.PushTargets(ctx)
	if err != nil {
		slog.Error("list the push subscriptions", m.requestID().LogAttr(), "error", err)
		return
	}
	targets = slices.DeleteFunc(targets, func(t websession.PushTarget) bool { return m.skips(t.Session) })
	var pushes sync.WaitGroup
	for _, t := range targets {
		pushes.Go(func() { s.push(ctx, t, out) })
	}
	pushes.Wait()
}

// Pushes out to one target, and drops a subscription that its push service no
// longer has (ADR 0025).
func (s *Sender) push(ctx context.Context, t websession.PushTarget, out outgoing) {
	err := out.post(ctx, t.Subscription)
	switch {
	case errors.Is(err, errSubscriptionGone):
		s.drop(ctx, t)
	case err != nil:
		slog.Warn("push failed", t.LogAttr(), "error", err)
	}
}

// The push service no longer has the subscription (RFC 8030).
var errSubscriptionGone = errors.New("push subscription gone")

// Sends one push. Errors with errSubscriptionGone when the push service answers
// 404 or 410. Errors when it answers any other status of 300 or more.
func (o outgoing) post(ctx context.Context, sub push.Subscription) error {
	resp, err := webpush.SendNotificationWithContext(ctx, o.body, webSubscription(sub), o.opts)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return errSubscriptionGone
	case resp.StatusCode >= http.StatusMultipleChoices:
		return fmt.Errorf("push service answered %s", resp.Status)
	}
	return nil
}

func webSubscription(sub push.Subscription) *webpush.Subscription {
	return &webpush.Subscription{
		Endpoint: string(sub.Endpoint),
		Keys:     webpush.Keys{P256dh: string(sub.Keys.P256dh), Auth: string(sub.Keys.Auth)},
	}
}

func (s *Sender) drop(ctx context.Context, t websession.PushTarget) {
	if err := s.store.DeletePushTarget(ctx, t); err != nil {
		slog.Error("drop a gone push subscription", t.LogAttr(), "error", err)
		return
	}
	slog.Info("dropped a push subscription that its push service no longer has", t.LogAttr())
}

// Returns the Topic of a request's pushes, so a push service keeps only the
// newest one it has not delivered. A Topic is at most 32 base64url characters
// (RFC 8030).
func topic(id approval.RequestID) string {
	sum := sha256.Sum256([]byte(id))
	return base64.RawURLEncoding.EncodeToString(sum[:24])
}
