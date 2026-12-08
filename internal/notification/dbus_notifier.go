// Package notification provides desktop notifications for approval requests.
package notification

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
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

// The button behind a click on the notification body, which opens the request
// in the web UI. The default action has no label.
var openButton = Button{actionDefault, ""}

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
