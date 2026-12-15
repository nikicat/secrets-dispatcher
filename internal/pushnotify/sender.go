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

// How long a push service may wait to deliver an ended message, so a browser
// that was offline still closes the request's notification.
const endedTTL = 24 * time.Hour

// How long one round of pushes may take, and how long Close waits for the
// rounds in flight.
const sendTimeout = 30 * time.Second

// What happened to a request.
type Event string

const (
	EventCreated Event = "created"
	EventEnded   Event = "ended"
)

// What a push carries. It can show on a locked screen, so it holds no
// description or data (ADR 0025).
type Message struct {
	Event     Event                  `json:"event"`
	ID        approval.RequestID     `json:"id"`
	Action    approval.Action        `json:"action,omitzero"`
	Requester approval.RequesterName `json:"requester,omitzero"`
}

// Pushes each request to every live session's subscription, and an ended
// message when it ends. It waits for the notification delay, as a desktop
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
		<-created
		s.send(ctx, ended(id))
	})
}

// Starts the created round of p, and closes done once it has run or will not
// run.
func (s *Sender) startCreated(p approval.Pending, done chan<- struct{}) {
	started := s.rounds.start(func(ctx context.Context) {
		defer close(done)
		s.send(ctx, created(p))
	})
	if !started {
		close(done)
	}
}

// Waits for the rounds in flight, at most sendTimeout, and starts no more.
func (s *Sender) Close() { s.rounds.close() }

type delivery struct {
	message Message
	ttl     time.Duration
	urgency webpush.Urgency
}

// Returns the delivery of a new request, which is urgent and useless once the
// request expires.
func created(p approval.Pending) delivery {
	return delivery{
		message: Message{Event: EventCreated, ID: p.ID, Action: p.Text.Action, Requester: p.SenderInfo.Requester().Name()},
		ttl:     time.Until(p.ExpiresAt),
		urgency: webpush.UrgencyHigh,
	}
}

func ended(id approval.RequestID) delivery {
	return delivery{message: Message{Event: EventEnded, ID: id}, ttl: endedTTL, urgency: webpush.UrgencyNormal}
}

// What every target of a round gets.
type outgoing struct {
	body []byte
	opts *webpush.Options
}

// Returns the push of d, with base and the delivery's own options.
func (d delivery) prepare(base webpush.Options) outgoing {
	body, err := json.Marshal(d.message)
	if err != nil {
		panic(err) // a Message holds only text
	}
	base.Topic = topic(d.message.ID)
	base.TTL = max(0, int(d.ttl.Seconds()))
	base.Urgency = d.urgency
	// webpush-go appends to the body, which the pushes share.
	return outgoing{slices.Clip(body), &base}
}

// Pushes d to every push target.
func (s *Sender) send(ctx context.Context, d delivery) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	out := d.prepare(s.base)
	targets, err := s.store.PushTargets(ctx)
	if err != nil {
		slog.Error("list the push subscriptions", d.message.ID.LogAttr(), "error", err)
		return
	}
	var pushes sync.WaitGroup
	for _, t := range targets {
		pushes.Go(func() { s.push(ctx, t, out) })
	}
	pushes.Wait()
}

// Pushes out to one target, and drops a subscription that its push service no
// longer has (ADR 0025).
func (s *Sender) push(ctx context.Context, t websession.PushTarget, out outgoing) {
	log := slog.With("session", t.Session, "endpoint", t.Subscription.Endpoint)
	err := out.post(ctx, t.Subscription)
	switch {
	case errors.Is(err, errSubscriptionGone):
		s.drop(ctx, t, log)
	case err != nil:
		log.Warn("push failed", "error", err)
	}
}

// The push service no longer has the subscription (RFC 8030).
var errSubscriptionGone = errors.New("push subscription gone")

// Sends one push. Errors with errSubscriptionGone when the push service answers
// 404 or 410, and when it does not accept the push otherwise.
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

func (s *Sender) drop(ctx context.Context, t websession.PushTarget, log *slog.Logger) {
	if err := s.store.DeletePushTarget(ctx, t); err != nil {
		log.Error("drop a gone push subscription", "error", err)
		return
	}
	log.Info("dropped a push subscription that its push service no longer has")
}

// Returns the Topic of a request's pushes, so a push service keeps only the
// newest one it has not delivered. A Topic is at most 32 base64url characters
// (RFC 8030).
func topic(id approval.RequestID) string {
	sum := sha256.Sum256([]byte(id))
	return base64.RawURLEncoding.EncodeToString(sum[:24])
}
