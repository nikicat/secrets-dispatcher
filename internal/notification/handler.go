package notification

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sync"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/delaygroup"
)

// Resolves approval requests.
type Approver interface {
	Decide(id approval.RequestID, d approval.Decision) error
	AddRuleFromCancelled(requestID approval.RequestID, d approval.RuleDuration) error
	ApproveAndAddRule(id approval.RequestID, by approval.Surface, d approval.RuleDuration) error
}

// How long a rule made from a notification lasts, since its buttons take no input.
var ruleDuration = approval.MustParseRuleDuration(2 * time.Minute)

// The rule duration as notifications show it.
var ruleDurationLabel = formatDurationShort(ruleDuration.Duration())

// The surface that decides requests from a notification.
const surface = approval.SurfaceNotification

// A notification button and what a click on it does.
type notificationAction struct {
	key   actionKey
	label string
	// Logged at debug level when run finds no such request.
	notFound string
	run      func(h *Handler, req approval.RequestID) error
}

func (a notificationAction) button() Button {
	return Button{a.key, a.label}
}

var (
	// A click on the notification body, which the freedesktop notification
	// spec keys "default" and shows without a label.
	openAction = notificationAction{
		key: "default",
		run: func(h *Handler, req approval.RequestID) error {
			return h.openURL(h.listenAddr.RequestURL(req))
		},
	}
	approveAction = notificationAction{
		key: "approve", label: "Approve", notFound: "request already resolved",
		run: func(h *Handler, req approval.RequestID) error {
			return h.approver.Decide(req, approval.Approval(surface))
		},
	}
	approveAndAddRuleAction = notificationAction{
		key: "approve_and_add_rule", label: "Approve " + ruleDurationLabel, notFound: "request already resolved",
		run: func(h *Handler, req approval.RequestID) error {
			return h.approver.ApproveAndAddRule(req, surface, ruleDuration)
		},
	}
	denyAction = notificationAction{
		key: "deny", label: "Deny", notFound: "request already resolved",
		run: func(h *Handler, req approval.RequestID) error {
			return h.approver.Decide(req, approval.Denial(surface))
		},
	}
	addRuleAction = notificationAction{
		key: "add_rule", label: "Add rule", notFound: "no cancelled request to make a rule from",
		run: func(h *Handler, req approval.RequestID) error {
			return h.approver.AddRuleFromCancelled(req, ruleDuration)
		},
	}
	// Closing the notification is all it does.
	dismissAction = notificationAction{
		key: "dismiss", label: "Dismiss",
		run: func(*Handler, approval.RequestID) error { return nil },
	}
)

// The action of each key a notification server may send back.
var actionsByKey = func() map[actionKey]notificationAction {
	byKey := make(map[actionKey]notificationAction)
	for _, a := range []notificationAction{openAction, approveAction, approveAndAddRuleAction, denyAction, addRuleAction, dismissAction} {
		byKey[a.key] = a
	}
	return byKey
}()

// The desktop notification surface for approving requests (ADR 0007).
type Handler struct {
	// Rules show only in the web UI.
	approval.IgnoreEvents

	notifier          Notifier
	approver          Approver
	listenAddr        config.ListenAddr
	showPIDs          bool
	notificationDelay time.Duration
	openURL           func(string) error

	mu    sync.Mutex
	shown shownNotifications
	// The request whose refusal notification is on screen.
	lastRefused approval.RequestID
	pending     *delaygroup.Group[approval.RequestID] // notifications waiting for the grace period
}

var _ approval.Observer = (*Handler)(nil)

// The notification shown for each request, and the request of each
// notification.
type shownNotifications struct {
	notifications map[approval.RequestID]NotificationID
	requests      map[NotificationID]approval.RequestID
}

func (s shownNotifications) track(req approval.RequestID, id NotificationID) {
	s.notifications[req] = id
	s.requests[id] = req
}

func (s shownNotifications) forgetRequest(req approval.RequestID) (NotificationID, bool) {
	id, ok := s.notifications[req]
	if ok {
		delete(s.notifications, req)
		delete(s.requests, id)
	}
	return id, ok
}

func (s shownNotifications) forgetNotification(id NotificationID) (approval.RequestID, bool) {
	req, ok := s.requests[id]
	if ok {
		delete(s.requests, id)
		delete(s.notifications, req)
	}
	return req, ok
}

// Opens url in the user's browser with xdg-open, without waiting for it to exit.
// Errors when xdg-open cannot be started.
func OpenURL(url string) error {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // Reaps the child, so it leaves no zombie.
	return nil
}

type HandlerConfig struct {
	// The web UI that a click on a notification opens.
	ListenAddr config.ListenAddr
	// Each process of a chain shows its PID.
	ShowPIDs bool
	// A request's notification shows only once this has passed, so a request
	// that ends sooner shows none.
	NotificationDelay time.Duration
}

func NewHandler(notifier Notifier, approver Approver, cfg HandlerConfig) *Handler {
	return &Handler{
		notifier:          notifier,
		approver:          approver,
		listenAddr:        cfg.ListenAddr,
		showPIDs:          cfg.ShowPIDs,
		notificationDelay: cfg.NotificationDelay,
		openURL:           OpenURL,
		shown: shownNotifications{
			notifications: make(map[approval.RequestID]NotificationID),
			requests:      make(map[NotificationID]approval.RequestID),
		},
		pending: delaygroup.New[approval.RequestID](),
	}
}

// Reads from the given actions channel and resolves requests.
// Blocks until the channel is closed or the context is cancelled.
func (h *Handler) ListenActions(ctx context.Context, actions <-chan Action) {
	for {
		select {
		case <-ctx.Done():
			return
		case action, ok := <-actions:
			if !ok {
				return
			}
			h.handleAction(action)
		}
	}
}

func (h *Handler) handleAction(action Action) {
	// Forgotten before resolving: the click already dismissed it, and a Close
	// would make the server send a duplicate ActionInvoked.
	h.mu.Lock()
	reqID, ok := h.shown.forgetNotification(action.NotificationID)
	h.mu.Unlock()

	if !ok {
		return
	}

	a, ok := actionsByKey[action.ActionKey]
	if !ok {
		slog.Debug("unknown action key", "action", action.ActionKey, reqID.LogAttr())
		return
	}
	err := a.run(h, reqID)
	if errors.Is(err, approval.ErrNotFound) {
		slog.Debug(a.notFound, "action", a.key, reqID.LogAttr())
	} else if err != nil {
		slog.Error("notification action failed", "action", a.key, reqID.LogAttr(), "error", err)
	}
}

func (h *Handler) RequestCreated(p approval.Pending) {
	if h.notificationDelay <= 0 {
		h.sendNotification(p.Request)
		return
	}
	h.pending.Schedule(p.Request.ID, h.notificationDelay, func() {
		h.sendNotification(p.Request)
	})
}

func (h *Handler) RequestEnded(entry approval.HistoryEntry) {
	switch entry.Decision.Resolution() {
	case approval.ResolutionCancelled:
		h.handleCancelled(entry.Request)
	case approval.ResolutionRefused:
		h.handleRefused(entry.Request)
	default:
		h.handleResolved(entry.Request.ID)
	}
}

// Shows a desktop notification that the request was refused unasked (ADR
// 0019). It closes the previous refusal's notification, so only one refusal is
// on screen.
func (h *Handler) handleRefused(req *approval.Request) {
	id, err := h.notifier.Notify(Message{Summary: "Request refused", Body: h.formatBody(req), Icon: "dialog-error", Buttons: []Button{openAction.button()}})
	if err != nil {
		slog.Error("failed to send the refusal notification", "error", err, req.ID.LogAttr())
		return
	}
	h.mu.Lock()
	prev := h.lastRefused
	h.lastRefused = req.ID
	h.shown.track(req.ID, id)
	h.mu.Unlock()
	h.closeFor(prev)
}

// Returns the title and the icon of a request's notification.
func notificationMeta(t approval.RequestType) (title, icon string) {
	switch t {
	case approval.RequestTypeGPGSign:
		return "Sign commit", "emblem-important"
	case approval.RequestTypeSearch:
		return "Secrets searched", "dialog-password"
	case approval.RequestTypeDelete:
		return "Deletion requested", "dialog-warning"
	case approval.RequestTypeWrite:
		return "Secret write requested", "dialog-warning"
	case approval.RequestTypeSSHSign:
		return "SSH key requested", "dialog-password"
	case approval.RequestTypeHTTP:
		return "HTTP request", "network-transmit"
	default:
		return "Secret requested", "dialog-password"
	}
}

// Returns a compact label for the given duration, such as "2m" or "1m30s".
func formatDurationShort(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	m := int(d.Minutes())
	s := int(d.Seconds()) % 60
	if m > 0 && s == 0 {
		return fmt.Sprintf("%dm", m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func (h *Handler) approvalButtons(req *approval.Request) []Button {
	buttons := []Button{openAction.button(), approveAction.button()}
	if req.EarnsRule() {
		buttons = append(buttons, approveAndAddRuleAction.button())
	}
	return append(buttons, denyAction.button())
}

// Returns the notification that offers a temporary rule for a request that
// timed out.
func followUpMessage(req *approval.Request) Message {
	invoker := req.SenderInfo.InvokerName()
	if invoker == "" {
		invoker = "client"
	}
	return Message{
		Summary: fmt.Sprintf("%s timed out", invoker),
		Body:    fmt.Sprintf("Approve similar requests for %s?", ruleDurationLabel),
		Icon:    "dialog-question",
		Buttons: []Button{addRuleAction.button(), dismissAction.button()},
	}
}

func (h *Handler) sendNotification(req *approval.Request) {
	title, icon := notificationMeta(req.Type())
	id, err := h.notifier.Notify(Message{Summary: title, Body: h.formatBody(req), Icon: icon, Buttons: h.approvalButtons(req)})
	if err != nil {
		slog.Error("failed to send notification", "error", err, req.ID.LogAttr())
		return
	}

	h.mu.Lock()
	h.shown.track(req.ID, id)
	h.mu.Unlock()

	slog.Debug("sent desktop notification", req.ID.LogAttr(), "notification_id", id)
}

func (h *Handler) handleCancelled(req *approval.Request) {
	if h.pending.Cancel(req.ID) {
		slog.Debug("suppressed notification for quickly-cancelled request", req.ID.LogAttr())
		return // no notification was shown, skip the follow-up too
	}

	h.closeFor(req.ID)

	// The follow-up only offers a temporary rule.
	if !req.EarnsRule() {
		return
	}

	newID, err := h.notifier.Notify(followUpMessage(req))
	if err != nil {
		slog.Error("failed to send add-rule notification", "error", err, req.ID.LogAttr())
		return
	}

	h.mu.Lock()
	h.shown.track(req.ID, newID)
	h.mu.Unlock()

	slog.Debug("sent add-rule notification", req.ID.LogAttr(), "notification_id", newID)
}

func (h *Handler) handleResolved(requestID approval.RequestID) {
	if h.pending.Cancel(requestID) {
		return
	}
	h.closeFor(requestID)
}

// Closes the notification shown for the request, if any.
func (h *Handler) closeFor(requestID approval.RequestID) {
	h.mu.Lock()
	notifID, ok := h.shown.forgetRequest(requestID)
	h.mu.Unlock()
	if !ok {
		return
	}
	if err := h.notifier.Close(notifID); err != nil {
		slog.Debug("failed to close notification", "error", err, "notification_id", notifID)
		return
	}
	slog.Debug("closed desktop notification", requestID.LogAttr(), "notification_id", notifID)
}
