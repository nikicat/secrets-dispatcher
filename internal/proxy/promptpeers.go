package proxy

import (
	"context"
	"sync"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// A method of the prompt protocol. gnome-keyring calls the prompter's methods,
// and the prompter calls back on gnome-keyring's callback object.
type promptMethod string

const (
	beginPrompting promptMethod = "BeginPrompting"
	performPrompt  promptMethod = "PerformPrompt"
	stopPrompting  promptMethod = "StopPrompting"
	promptReady    promptMethod = "PromptReady"
	promptDone     promptMethod = "PromptDone"
)

// Returns the method qualified with its interface, as godbus calls take it.
func (m promptMethod) qualified() string {
	if m == promptReady || m == promptDone {
		return prompterCallbackInterface.Member(string(m))
	}
	return prompterInterface.Member(string(m))
}

// The errors that a prompt answers a call with on its own.
var (
	errWrongSender     = dbustypes.AccessDenied.WithMessage("the prompt waits for this call from another caller")
	errPromptOver      = dbustypes.Failed.WithMessage("the prompt is over")
	errUnknownCallback = dbustypes.Failed.WithMessage("no prompt is open for this callback")
)

// Where one kind of incoming call waits until the prompt takes it.
type callQueue[A any] struct {
	calls chan request[A]
	ended <-chan struct{}
	// The answer to a call that the prompt did not take before it ended.
	afterEnd *dbus.Error
}

func newCallQueue[A any](ended <-chan struct{}, afterEnd *dbus.Error) callQueue[A] {
	return callQueue[A]{calls: make(chan request[A]), ended: ended, afterEnd: afterEnd}
}

// Hands a call with the given arguments to the prompt and returns the prompt's
// answer, or afterEnd when the prompt ends first.
func (q callQueue[A]) hand(args A) *dbus.Error {
	call := newRequest(args)
	select {
	case q.calls <- call:
		return asReply(call.awaitReply())
	case <-q.ended:
		return q.afterEnd
	}
}

// Returns the error as the answer to a D-Bus call. Nil when err is nil.
func asReply(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	return dbustypes.AsDBusError(err)
}

// One prompt on one bus: the connection, and gnome-keyring's callback path,
// which names the prompt in each call.
type promptOnBus struct {
	conn     *dbus.Conn
	callback dbus.ObjectPath
	logger   *logging.Logger
}

// Calls the given method of the given peer at the given path, starting no
// peer. Errors when the call fails, its reply is late, or the given context
// ends.
func (b promptOnBus) call(ctx context.Context, peer dbustypes.Name, path dbus.ObjectPath, method promptMethod, args ...any) error {
	return callForwarder{dst: b.conn, dstName: peer, flags: dbus.FlagNoAutoStart}.call(ctx, path, method.qualified(), args...)
}

// Logs the outcome of a call that ends the prompt for a peer.
func (b promptOnBus) logFarewell(msg string, err error, args ...any) {
	args = append(args, "callback", b.callback)
	if err != nil {
		b.logger.Warn(msg, append(args, "error", err)...)
		return
	}
	b.logger.Info(msg, args...)
}

// gnome-keyring on the backend bus, as one prompt reaches it.
type backendKeyring struct {
	promptOnBus
	name    sender.UniqueName
	opening request[noArgs]
	// Closes when the prompt ends.
	left         <-chan struct{}
	performQueue callQueue[performArgs]
	stopQueue    callQueue[noArgs]
}

var _ keyringPeer = (*backendKeyring)(nil)

func (k *backendKeyring) begun() request[noArgs]                { return k.opening }
func (k *backendKeyring) performs() <-chan request[performArgs] { return k.performQueue.calls }
func (k *backendKeyring) stops() <-chan request[noArgs]         { return k.stopQueue.calls }
func (k *backendKeyring) gone() <-chan struct{}                 { return k.left }

func (k *backendKeyring) ready(ctx context.Context, args readyArgs) error {
	return k.call(ctx, k.name.BusName(), k.callback, promptReady, args...)
}

func (k *backendKeyring) done(ctx context.Context) error {
	err := k.call(ctx, k.name.BusName(), k.callback, promptDone)
	k.logFarewell("ended the keyring prompt for gnome-keyring", err)
	return err
}

// Hands gnome-keyring's PerformPrompt to the prompt and returns its answer.
// Errors when another caller makes it, or the prompt ends first.
func (k *backendKeyring) takePerform(msg dbus.Message) *dbus.Error {
	if senderOf(msg) != k.name {
		return errWrongSender
	}
	return k.performQueue.hand(performArgs(msg.Body))
}

// Hands gnome-keyring's StopPrompting to the prompt and returns its answer. A
// prompt that ends first has nothing left to stop. Errors when another caller
// makes it.
func (k *backendKeyring) takeStop(msg dbus.Message) *dbus.Error {
	if senderOf(msg) != k.name {
		return errWrongSender
	}
	return k.stopQueue.hand(noArgs{})
}

// The prompters on the session bus, as one prompt reaches them. It serves
// gnome-keyring's callback object there, and pins the prompt to the prompter
// whose callback comes first.
type sessionPrompters struct {
	promptOnBus
	departures *departureRouter
	// Ends when the prompt ends.
	ctx context.Context

	mu sync.Mutex
	// Nil until the first callback.
	pin *pinnedPrompter
	// Takes the pin once.
	pins chan prompterPeer
}

var _ prompterName = (*sessionPrompters)(nil)

func (s *sessionPrompters) begin(ctx context.Context) error {
	// Unlike any other call, it may start a prompter.
	byName := callForwarder{dst: s.conn, dstName: systemPrompterName}
	err := byName.call(ctx, systemPrompterPath, beginPrompting.qualified(), s.callback)
	if err != nil {
		s.logger.Warn("no session prompter took the keyring unlock prompt", "callback", s.callback, "error", err)
	}
	return err
}

func (s *sessionPrompters) pinned() <-chan prompterPeer { return s.pins }

func (s *sessionPrompters) stop(ctx context.Context) error {
	err := s.call(ctx, systemPrompterName, systemPrompterPath, stopPrompting, s.callback)
	s.logFarewell("stopped the keyring prompt on the session prompter", err, "prompter", systemPrompterName)
	return err
}

// Serves the callback object on the session bus. Errors when it cannot be
// exported.
func (s *sessionPrompters) export() error {
	return s.conn.Export(s, s.callback, string(prompterCallbackInterface))
}

// Takes the callback object down.
func (s *sessionPrompters) unexport() {
	// Teardown is best-effort, so an error is ignored.
	_ = s.conn.Export(nil, s.callback, string(prompterCallbackInterface))
}

// Relays the prompter's answer, with the exchange that carries the encrypted
// password unread (ADR 0009), to gnome-keyring. Errors when the caller is not
// the prompter of the prompt, or the prompt ends first.
func (s *sessionPrompters) PromptReady(msg dbus.Message, reply string, properties map[string]dbus.Variant, exchange string) *dbus.Error {
	p, err := s.pinTo(senderOf(msg))
	if err != nil {
		return err
	}
	return p.readyQueue.hand(readyArgs(msg.Body))
}

// Relays to gnome-keyring that the prompter ended the prompt. Errors when the
// caller is not the prompter of the prompt, or the prompt ends first.
func (s *sessionPrompters) PromptDone(msg dbus.Message) *dbus.Error {
	p, err := s.pinTo(senderOf(msg))
	if err != nil {
		return err
	}
	return p.doneQueue.hand(noArgs{})
}

// Returns the prompter that the prompt is pinned to, pinning it to the given
// caller when it is the first. Errors when the prompt is over or pinned to
// another prompter.
func (s *sessionPrompters) pinTo(caller sender.UniqueName) (*pinnedPrompter, *dbus.Error) {
	if s.ctx.Err() != nil {
		return nil, errPromptOver
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pin == nil {
		s.pin = &pinnedPrompter{
			promptOnBus: s.promptOnBus,
			name:        caller,
			left:        s.departures.watch(s.ctx, busPeer{s.conn, caller}),
			readyQueue:  newCallQueue[readyArgs](s.ctx.Done(), errPromptOver),
			doneQueue:   newCallQueue[noArgs](s.ctx.Done(), errPromptOver),
		}
		s.pins <- s.pin
	}
	if s.pin.name != caller {
		return nil, errWrongSender
	}
	return s.pin, nil
}

// The prompter on the session bus that one prompt is pinned to.
type pinnedPrompter struct {
	promptOnBus
	name       sender.UniqueName
	left       <-chan struct{}
	readyQueue callQueue[readyArgs]
	doneQueue  callQueue[noArgs]
}

var _ prompterPeer = (*pinnedPrompter)(nil)

func (p *pinnedPrompter) readies() <-chan request[readyArgs] { return p.readyQueue.calls }
func (p *pinnedPrompter) dones() <-chan request[noArgs]      { return p.doneQueue.calls }
func (p *pinnedPrompter) gone() <-chan struct{}              { return p.left }

func (p *pinnedPrompter) perform(ctx context.Context, args performArgs) error {
	return p.call(ctx, p.name.BusName(), systemPrompterPath, performPrompt, args...)
}

func (p *pinnedPrompter) stop(ctx context.Context) error {
	err := p.call(ctx, p.name.BusName(), systemPrompterPath, stopPrompting, p.callback)
	p.logFarewell("stopped the keyring prompt on the session prompter", err, "prompter", p.name)
	return err
}
