package pushnotify

import (
	"encoding/json"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// What a push carries, one variant per event. It can show on a locked screen,
// so it holds no description or data (ADR 0025).
type message interface {
	json.Marshaler
	event() event
	requestID() approval.RequestID
	// Returns how long a push service may hold the message for a browser that
	// is offline.
	ttl() time.Duration
	urgency() webpush.Urgency
	// Reports whether the session's browser goes without the message.
	skips(session approval.SessionName) bool
}

// What happened to a request, as the event field of a message names it.
type event string

const (
	eventCreated event = "created"
	eventEnded   event = "ended"
)

// Tells of a new request. It is urgent, and expires with the request.
type createdMessage struct {
	ID        approval.RequestID     `json:"id"`
	Action    approval.Action        `json:"action,omitzero"`
	Requester approval.RequesterName `json:"requester,omitzero"`
	expires   time.Time
}

func newCreatedMessage(p approval.Pending) createdMessage {
	return createdMessage{ID: p.ID, Action: p.Text.Action, Requester: p.SenderInfo.Requester().Name(), expires: p.ExpiresAt}
}

func (createdMessage) event() event                    { return eventCreated }
func (m createdMessage) requestID() approval.RequestID { return m.ID }
func (m createdMessage) ttl() time.Duration            { return time.Until(m.expires) }
func (createdMessage) urgency() webpush.Urgency        { return webpush.UrgencyHigh }
func (createdMessage) skips(approval.SessionName) bool { return false }

// smell: endedMessage.MarshalJSON repeats this body — kept, Go cannot embed a
// type parameter and encoding/json has no inline. Fix when encoding/json/v2 is
// the default.
func (m createdMessage) MarshalJSON() ([]byte, error) {
	type fields createdMessage
	return json.Marshal(struct {
		Event event `json:"event"`
		fields
	}{m.event(), fields(m)})
}

// Lets a browser close the notification of a request that has ended. The
// session that answered gets none, since its answer closed it (ADR 0025).
type endedMessage struct {
	ID       approval.RequestID `json:"id"`
	decision approval.Decision
}

func (endedMessage) event() event                    { return eventEnded }
func (m endedMessage) requestID() approval.RequestID { return m.ID }

// Returns a day, so that a browser that was offline still closes the
// notification.
func (endedMessage) ttl() time.Duration       { return 24 * time.Hour }
func (endedMessage) urgency() webpush.Urgency { return webpush.UrgencyNormal }
func (m endedMessage) skips(session approval.SessionName) bool {
	return m.decision.MadeBy(session)
}

func (m endedMessage) MarshalJSON() ([]byte, error) {
	type fields endedMessage
	return json.Marshal(struct {
		Event event `json:"event"`
		fields
	}{m.event(), fields(m)})
}
