package proxy

import (
	"context"
	"errors"
	"sync"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// A method of the prompt protocol, qualified with its interface. gnome-keyring
// calls the prompter's methods, and the prompter calls back on gnome-keyring's
// callback object.
type promptMethod string

const (
	beginPrompting = promptMethod(prompterInterface + ".BeginPrompting")
	performPrompt  = promptMethod(prompterInterface + ".PerformPrompt")
	stopPrompting  = promptMethod(prompterInterface + ".StopPrompting")
	promptReady    = promptMethod(prompterCallbackInterface + ".PromptReady")
	promptDone     = promptMethod(prompterCallbackInterface + ".PromptDone")
)

// The errors that a prompt answers a call with on its own.
var (
	errWrongSender     = dbustypes.AccessDenied.WithMessage("the prompt waits for this call from another caller")
	errPromptOver      = dbustypes.Failed.WithMessage("the prompt is over")
	errUnknownCallback = dbustypes.Failed.WithMessage("no prompt is open for this callback")
)

// Where one kind of incoming call waits until the prompt takes it.
type callQueue[A any] struct {
	// The only caller that the prompt takes these calls from.
	from  sender.UniqueName
	calls chan request[A]
	ended <-chan struct{}
	// The answer to a call that the prompt did not take before it ended.
	afterEnd *dbus.Error
}

func newCallQueue[A any](from sender.UniqueName, ended <-chan struct{}, afterEnd *dbus.Error) callQueue[A] {
	return callQueue[A]{from: from, calls: make(chan request[A]), ended: ended, afterEnd: afterEnd}
}

// Hands a call with the given arguments to the prompt and returns the prompt's
// answer, or afterEnd when the prompt ends first. Errors when the caller is not
// the one the queue serves.
func (q callQueue[A]) hand(caller sender.UniqueName, args A) *dbus.Error {
	if caller != q.from {
		return errWrongSender
	}
	err := newRequest(args).handTo(q.calls, q.ended)
	if errors.Is(err, errEndedFirst) {
		return q.afterEnd
	}
	return asReply(err)
}

// An object of a peer on a bus that the prompt calls.
type callTarget struct {
	conn  *dbus.Conn
	name  dbustypes.Name
	path  dbus.ObjectPath
	flags dbus.Flags
}

// Returns the same object, called without starting a peer.
func (t callTarget) noAutoStart() callTarget {
	t.flags = dbus.FlagNoAutoStart
	return t
}

// Returns the peer's object at the given path, called without starting a peer.
func (p busPeer) object(path dbus.ObjectPath) callTarget {
	return callTarget{conn: p.conn, name: p.name.BusName(), path: path}.noAutoStart()
}

// Calls the given method and waits for its reply for at most busCallTimeout.
// Errors when the call fails, its reply is late, or the given context ends.
func (t callTarget) call(ctx context.Context, method promptMethod, args ...any) error {
	ctx, cancel := withBusTimeout(ctx)
	defer cancel()
	return t.conn.Object(string(t.name), t.path).CallWithContext(ctx, string(method), t.flags, args...).Err
}

// One prompt. gnome-keyring's callback path names it in every call.
type keyringPrompt struct {
	callback dbus.ObjectPath
	logger   *logging.Logger
	// Closes when the prompt is over.
	ended      <-chan struct{}
	departures *departureRouter
}

// Logs the outcome of a call that ends the prompt for a peer.
func (p keyringPrompt) logFarewell(msg string, err error, args ...any) {
	args = append(args, "callback", p.callback)
	if err != nil {
		p.logger.Warn(msg, append(args, "error", err)...)
		return
	}
	p.logger.Info(msg, args...)
}

// The gnome-keyring that opened one prompt, on the backend bus.
type backendKeyring struct {
	keyringPrompt
	// gnome-keyring's callback object.
	target       callTarget
	opening      request[noArgs]
	left         <-chan struct{}
	performQueue callQueue[performArgs]
	stopQueue    callQueue[noArgs]
}

// Returns the given gnome-keyring, which opened the prompt with the given
// BeginPrompting.
func newBackendKeyring(prompt keyringPrompt, peer busPeer, begin request[noArgs]) *backendKeyring {
	return &backendKeyring{
		keyringPrompt: prompt,
		target:        peer.object(prompt.callback),
		opening:       begin,
		left:          prompt.departures.watch(peer),
		performQueue:  newCallQueue[performArgs](peer.name, prompt.ended, errPromptOver),
		stopQueue:     newCallQueue[noArgs](peer.name, prompt.ended, nil),
	}
}

var _ keyringPeer = (*backendKeyring)(nil)

func (k *backendKeyring) begun() request[noArgs]                { return k.opening }
func (k *backendKeyring) performs() <-chan request[performArgs] { return k.performQueue.calls }
func (k *backendKeyring) stops() <-chan request[noArgs]         { return k.stopQueue.calls }
func (k *backendKeyring) gone() <-chan struct{}                 { return k.left }

func (k *backendKeyring) ready(ctx context.Context, args readyArgs) error {
	return k.target.call(ctx, promptReady, args...)
}

func (k *backendKeyring) done(ctx context.Context) error {
	err := k.target.call(ctx, promptDone)
	k.logFarewell("ended the keyring prompt for gnome-keyring", err)
	return err
}

// The prompter's object at one bus name, for one prompt.
type prompterObject struct {
	keyringPrompt
	target callTarget
}

func (p prompterObject) stop(ctx context.Context) error {
	err := p.target.call(ctx, stopPrompting, p.callback)
	p.logFarewell("stopped the keyring prompt on the session prompter", err, "prompter", p.target.name)
	return err
}

// The prompters on the session bus, for one prompt. It pins the prompt to the
// prompter that calls back first (ADR 0009).
type sessionPrompters struct {
	prompterObject
	conn *dbus.Conn
	// The prompter's name with auto-start: unlike any other call, begin may
	// start a prompter.
	starter callTarget

	mu sync.Mutex
	// Nil until the first callback.
	pin  *pinnedPrompter
	pins chan prompterPeer
}

// Returns the prompters on the given session bus connection, for one prompt.
func newSessionPrompters(prompt keyringPrompt, conn *dbus.Conn) *sessionPrompters {
	prompter := callTarget{conn: conn, name: systemPrompterName, path: systemPrompterPath}
	return &sessionPrompters{
		keyringPrompt: prompt,
		target:        prompter.noAutoStart(),
		conn:          conn,
		starter:       prompter,
		pins:          make(chan prompterPeer, 1),
	}
}

var _ prompterName = (*sessionPrompters)(nil)

func (s *sessionPrompters) begin(ctx context.Context) error {
	err := s.starter.call(ctx, beginPrompting, s.callback)
	if err != nil {
		s.logger.Warn("no session prompter took the keyring unlock prompt", "callback", s.callback, "error", err)
	}
	return err
}

func (s *sessionPrompters) pinned() <-chan prompterPeer { return s.pins }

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

// Relays the prompter's answer to gnome-keyring. Errors when the caller is not
// the prompter of the prompt, or the prompt ends first.
func (s *sessionPrompters) PromptReady(msg dbus.Message, reply string, properties map[string]dbus.Variant, exchange string) *dbus.Error {
	caller := senderOf(msg)
	p, err := s.pinTo(caller)
	if err != nil {
		return err
	}
	return p.readyQueue.hand(caller, readyArgs(msg.Body))
}

// Relays to gnome-keyring that the prompter ended the prompt. Errors when the
// caller is not the prompter of the prompt, or the prompt ends first.
func (s *sessionPrompters) PromptDone(msg dbus.Message) *dbus.Error {
	caller := senderOf(msg)
	p, err := s.pinTo(caller)
	if err != nil {
		return err
	}
	return p.doneQueue.hand(caller, noArgs{})
}

// Returns the prompter that the prompt is pinned to, and pins the prompt to the
// given caller when it is not pinned yet. Errors when the prompt is over.
func (s *sessionPrompters) pinTo(caller sender.UniqueName) (*pinnedPrompter, *dbus.Error) {
	if isClosed(s.ended) {
		return nil, errPromptOver
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pin == nil {
		s.pin = newPinnedPrompter(s.keyringPrompt, busPeer{s.conn, caller})
		s.pins <- s.pin
	}
	return s.pin, nil
}

// Checks whether the given channel is closed, without waiting.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// The prompter on the session bus that one prompt is pinned to.
type pinnedPrompter struct {
	prompterObject
	left       <-chan struct{}
	readyQueue callQueue[readyArgs]
	doneQueue  callQueue[noArgs]
}

var _ prompterPeer = (*pinnedPrompter)(nil)

// Returns the given prompter, which the prompt is pinned to.
func newPinnedPrompter(prompt keyringPrompt, peer busPeer) *pinnedPrompter {
	return &pinnedPrompter{
		keyringPrompt: prompt,
		target:        peer.object(systemPrompterPath),
		left:          prompt.departures.watch(peer),
		readyQueue:    newCallQueue[readyArgs](peer.name, prompt.ended, errPromptOver),
		doneQueue:     newCallQueue[noArgs](peer.name, prompt.ended, errPromptOver),
	}
}

func (p *pinnedPrompter) readies() <-chan request[readyArgs] { return p.readyQueue.calls }
func (p *pinnedPrompter) dones() <-chan request[noArgs]      { return p.doneQueue.calls }
func (p *pinnedPrompter) gone() <-chan struct{}              { return p.left }

func (p *pinnedPrompter) perform(ctx context.Context, args performArgs) error {
	return p.target.call(ctx, performPrompt, args...)
}
