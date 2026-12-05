// Package notification provides desktop notifications for approval requests.
package notification

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/delaygroup"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
)

const (
	notifyDest                          = "org.freedesktop.Notifications"
	notifyPath                          = "/org/freedesktop/Notifications"
	notifyInterface dbustypes.Interface = "org.freedesktop.Notifications"

	signalActionInvoked      = "ActionInvoked"
	signalNotificationClosed = "NotificationClosed"
)

// Approvals stay until they are closed (ADR 0007): critical urgency keeps them
// on GNOME, and an expire timeout of 0 keeps them on dunst, mako and KDE.
const (
	urgencyCritical byte  = 2
	expireNever     int32 = 0
)

// The capacity of a notifier's signal, action and closed channels.
const signalBuffer = 16

// The ID a notification server assigns to a notification it shows.
type NotificationID uint32

// A notification to show.
type Message struct {
	Summary string
	Body    string
	Icon    string
	Buttons []Button
}

type Notifier interface {
	Notify(m Message) (NotificationID, error)
	Close(id NotificationID) error
}

// Resolves approval requests.
type Approver interface {
	Approve(id approval.RequestID) error
	Deny(id approval.RequestID) error
	AddRuleFromCancelled(requestID approval.RequestID) error
	ApproveAndAutoApprove(id approval.RequestID) error
}

// An action's identifier on a notification. The notification server sends it
// back in ActionInvoked when the user picks the action (ADR 0007).
type actionKey string

const (
	// Invoked when the user clicks the notification body, per the freedesktop
	// notification spec.
	actionDefault               actionKey = "default"
	actionApprove               actionKey = "approve"
	actionApproveAndAutoApprove actionKey = "approve_and_auto_approve"
	actionDeny                  actionKey = "deny"
	actionAutoApprove           actionKey = "auto_approve"
	actionDismiss               actionKey = "dismiss"
)

type Button struct {
	Key   actionKey
	Label string
}

// An ActionInvoked signal for a notification we sent.
type Action struct {
	NotificationID NotificationID
	ActionKey      actionKey
}

// A NotificationClosed signal for a notification we sent. The server sends
// these only to the sending connection (ADR 0007).
type Closed struct {
	NotificationID NotificationID
	Reason         CloseReason
}

// Why a notification closed, as the freedesktop notification spec numbers it.
type CloseReason uint32

const (
	CloseExpired   CloseReason = 1
	CloseDismissed CloseReason = 2
	CloseByCall    CloseReason = 3
	CloseUndefined CloseReason = 4
)

// A Notifier on a private session bus connection. A call that finds the
// connection dropped reconnects and retries once.
type DBusNotifier struct {
	mu      sync.Mutex
	conn    *dbus.Conn
	signals chan *dbus.Signal
	actions chan Action
	closed  chan Closed
	done    chan struct{}
}

// Returns a notifier on a private session bus connection, already listening
// for ActionInvoked and NotificationClosed signals.
func NewDBusNotifier() (*DBusNotifier, error) {
	n := &DBusNotifier{
		signals: make(chan *dbus.Signal, signalBuffer),
		actions: make(chan Action, signalBuffer),
		closed:  make(chan Closed, signalBuffer),
		done:    make(chan struct{}),
	}

	if err := n.connect(); err != nil {
		return nil, err
	}

	go n.processSignals(n.signals)

	return n, nil
}

// Opens a private session-bus connection that delivers ActionInvoked and
// NotificationClosed signals. The caller holds n.mu.
func (n *DBusNotifier) connect() error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("connect to session bus: %w", err)
	}

	for _, member := range []string{signalActionInvoked, signalNotificationClosed} {
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(string(notifyInterface)),
			dbus.WithMatchMember(member),
		); err != nil {
			conn.Close()
			return fmt.Errorf("subscribe to %s: %w", member, err)
		}
	}

	conn.Signal(n.signals)
	n.conn = conn
	return nil
}

// Replaces the connection with a new one. The caller holds n.mu.
func (n *DBusNotifier) reconnect() error {
	if n.conn != nil {
		n.conn.Close()
	}
	n.signals = make(chan *dbus.Signal, signalBuffer)
	if err := n.connect(); err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}
	go n.processSignals(n.signals)
	slog.Info("reconnected to D-Bus session bus")
	return nil
}

// Returns the ActionInvoked signals of this connection's notifications. Events
// that find the buffer full are dropped.
func (n *DBusNotifier) Actions() <-chan Action {
	return n.actions
}

// Returns the NotificationClosed signals of this connection's notifications.
// Events that find the buffer full are dropped.
func (n *DBusNotifier) ClosedEvents() <-chan Closed {
	return n.closed
}

// Stops the signal listener goroutine and closes the D-Bus connection.
func (n *DBusNotifier) Stop() {
	close(n.done)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conn != nil {
		n.conn.Close()
	}
}

func (n *DBusNotifier) processSignals(ch <-chan *dbus.Signal) {
	for {
		select {
		case <-n.done:
			return
		case sig, ok := <-ch:
			if !ok {
				return // channel closed (connection died)
			}
			switch sig.Name {
			case notifyInterface.Member(signalActionInvoked):
				var a Action
				if dbus.Store(sig.Body, &a.NotificationID, &a.ActionKey) != nil {
					continue
				}
				if !offer(n.actions, a, n.done) {
					slog.Warn("dropped notification action: buffer full", "notification_id", a.NotificationID, "action", a.ActionKey)
				}
			case notifyInterface.Member(signalNotificationClosed):
				var c Closed
				if dbus.Store(sig.Body, &c.NotificationID, &c.Reason) != nil {
					continue
				}
				offer(n.closed, c, n.done)
			}
		}
	}
}

// Sends v on ch unless ch is full or done is closed, and reports whether it
// was sent. Never blocks: processSignals is the only reader of godbus's signal
// channel, so a blocked send would stop every later signal, and with it every
// approval button.
func offer[T any](ch chan<- T, v T, done <-chan struct{}) bool {
	select {
	case ch <- v:
		return true
	case <-done:
	default:
	}
	return false
}

// Runs op, and once more after reconnecting when op finds the connection
// closed.
func (n *DBusNotifier) retryOnClosed(op func() error) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := op()
	if errors.Is(err, dbus.ErrClosed) {
		if reconnErr := n.reconnect(); reconnErr != nil {
			return fmt.Errorf("%w (reconnect failed: %v)", err, reconnErr)
		}
		err = op()
	}
	return err
}

// Sends a notification that stays until it is closed (ADR 0007).
func (n *DBusNotifier) Notify(m Message) (NotificationID, error) {
	var id NotificationID
	err := n.retryOnClosed(func() (err error) {
		id, err = n.notify(m)
		return err
	})
	return id, err
}

func (n *DBusNotifier) notify(m Message) (NotificationID, error) {
	// The freedesktop notification spec takes actions as a flat list of
	// alternating key, label pairs.
	actions := make([]string, 0, 2*len(m.Buttons))
	for _, b := range m.Buttons {
		actions = append(actions, string(b.Key), b.Label)
	}
	call := n.conn.Object(notifyDest, notifyPath).Call(
		notifyInterface.Member("Notify"),
		0,
		"secrets-dispatcher", // app_name
		uint32(0),            // replaces_id (0 = new notification)
		m.Icon,
		m.Summary,
		m.Body,
		actions,
		map[string]dbus.Variant{"urgency": dbus.MakeVariant(urgencyCritical)},
		expireNever,
	)
	if call.Err != nil {
		return 0, fmt.Errorf("notify call: %w", call.Err)
	}

	var id uint32
	if err := call.Store(&id); err != nil {
		return 0, fmt.Errorf("store notify result: %w", err)
	}
	return NotificationID(id), nil
}

func (n *DBusNotifier) Close(id NotificationID) error {
	return n.retryOnClosed(func() error {
		call := n.conn.Object(notifyDest, notifyPath).Call(notifyInterface.Member("CloseNotification"), 0, uint32(id))
		if call.Err != nil {
			return fmt.Errorf("close notification: %w", call.Err)
		}
		return nil
	})
}

// The desktop notification surface for approving requests (ADR 0007).
type Handler struct {
	// Rules show only in the web UI.
	approval.IgnoreEvents

	notifier   Notifier
	approver   Approver
	listenAddr config.ListenAddr
	showPIDs   bool
	// The auto-approve duration as notifications show it, such as "2m".
	autoApproveLabel  string
	notificationDelay time.Duration
	openURL           func(string) error

	mu      sync.Mutex
	shown   shownNotifications
	pending *delaygroup.Group[approval.RequestID] // notifications waiting for the grace period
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
	// How long an "Approve 2m" rule lasts.
	AutoApproveDuration time.Duration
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
		autoApproveLabel:  formatDurationShort(cfg.AutoApproveDuration),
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

	var err error
	switch action.ActionKey {
	case actionDefault:
		if err := h.openURL(h.listenAddr.RequestURL(reqID)); err != nil {
			slog.Warn("failed to open the web UI from notification", "action", action.ActionKey, "request_id", reqID, "error", err)
		}
		return
	case actionApprove:
		err = h.approver.Approve(reqID)
	case actionApproveAndAutoApprove:
		err = h.approver.ApproveAndAutoApprove(reqID)
	case actionDeny:
		err = h.approver.Deny(reqID)
	case actionAutoApprove:
		err = h.approver.AddRuleFromCancelled(reqID)
	case actionDismiss:
		return // just close the notification, do nothing
	default:
		slog.Debug("unknown action key", "action", action.ActionKey, "request_id", reqID)
		return
	}

	if err != nil {
		if errors.Is(err, approval.ErrNotFound) {
			slog.Debug("request already resolved", "action", action.ActionKey, "request_id", reqID)
		} else {
			slog.Error("failed to resolve request from notification", "action", action.ActionKey, "request_id", reqID, "error", err)
		}
		return
	}

	slog.Info("resolved request from notification", "action", action.ActionKey, "request_id", reqID)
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
	if entry.Resolution == approval.ResolutionCancelled {
		h.handleCancelled(entry.Request)
		return
	}
	h.handleResolved(entry.Request.ID)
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
	buttons := []Button{{actionDefault, ""}, {actionApprove, "Approve"}}
	if req.AutoApprovable() {
		buttons = append(buttons, Button{actionApproveAndAutoApprove, "Approve " + h.autoApproveLabel})
	}
	return append(buttons, Button{actionDeny, "Deny"})
}

func (h *Handler) sendNotification(req *approval.Request) {
	title, icon := notificationMeta(req.Type())
	id, err := h.notifier.Notify(Message{Summary: title, Body: h.formatBody(req), Icon: icon, Buttons: h.approvalButtons(req)})
	if err != nil {
		slog.Error("failed to send notification", "error", err, "request_id", req.ID)
		return
	}

	h.mu.Lock()
	h.shown.track(req.ID, id)
	h.mu.Unlock()

	slog.Debug("sent desktop notification", "request_id", req.ID, "notification_id", id)
}

func (h *Handler) handleCancelled(req *approval.Request) {
	if h.pending.Cancel(req.ID) {
		slog.Debug("suppressed notification for quickly-cancelled request", "request_id", req.ID)
		return // no notification was shown, skip the follow-up too
	}

	h.closeFor(req.ID)

	// The follow-up only offers an auto-approve rule.
	if !req.AutoApprovable() {
		return
	}

	// Send a follow-up "Auto-approve?" notification
	invoker := req.SenderInfo.InvokerName
	if invoker == "" {
		invoker = "client"
	}
	newID, err := h.notifier.Notify(Message{
		Summary: fmt.Sprintf("%s timed out", invoker),
		Body:    fmt.Sprintf("Auto-approve similar requests for %s?", h.autoApproveLabel),
		Icon:    "dialog-question",
		Buttons: []Button{{actionAutoApprove, "Auto-approve"}, {actionDismiss, "Dismiss"}},
	})
	if err != nil {
		slog.Error("failed to send auto-approve notification", "error", err, "request_id", req.ID)
		return
	}

	h.mu.Lock()
	h.shown.track(req.ID, newID)
	h.mu.Unlock()

	slog.Debug("sent auto-approve notification", "request_id", req.ID, "notification_id", newID)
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
	slog.Debug("closed desktop notification", "request_id", requestID, "notification_id", notifID)
}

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
	if name := s.DisplayName(); name != "" {
		return fmt.Sprintf("<b>%s</b>@%s[%d]: ", escapeMarkup(name), client, s.PID)
	}
	if s.PID != 0 {
		return fmt.Sprintf("<b>%s</b>[%d]: ", client, s.PID)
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

	chain := req.SenderInfo.ProcessChain
	summary := req.Payload.Summary()
	if len(chain) > 0 {
		if summary != "" {
			fmt.Fprintf(&b, "<b>%s</b>", escapeMarkup(summary))
		}
		writeChain(chain)
	} else {
		b.WriteString(senderHeader(req.SenderInfo))
		if summary != "" {
			fmt.Fprintf(&b, "<i>%s</i>", escapeMarkup(summary))
		}
	}

	return b.String()
}
