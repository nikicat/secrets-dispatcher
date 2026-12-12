package proxy

import (
	"context"
	"errors"
)

// gnome-keyring, which opened the prompt.
type keyringPeer interface {
	// Returns the BeginPrompting call that opened the prompt.
	begun() request[noArgs]
	// Returns the PerformPrompt calls. Each one starts one round of the dialog.
	performs() <-chan request[performArgs]
	// Returns the StopPrompting calls. Each one closes the prompt.
	stops() <-chan request[noArgs]
	// Returns a channel that closes when gnome-keyring leaves the backend bus.
	gone() <-chan struct{}
	// Relays the prompter's answer to gnome-keyring. Errors when gnome-keyring
	// fails it.
	ready(ctx context.Context, args readyArgs) error
	// Tells gnome-keyring that the prompt is done. Errors as ready does.
	done(ctx context.Context) error
}

// The owner of the prompter's name on the session bus when the prompt opens
// (ADR 0009).
type prompterName interface {
	// Opens the prompt with the owner of the name, and starts a prompter when
	// nobody owns the name. Errors when no prompter takes the prompt.
	begin(ctx context.Context) error
	// Returns a channel that yields the prompter that the prompt is pinned to.
	// It yields only one.
	pinned() <-chan prompterPeer
	// Closes the prompt on the owner of the name. Unlike begin, it starts no
	// prompter, and errors when nobody owns the name.
	stop(ctx context.Context) error
}

// The prompter that the prompt is pinned to.
type prompterPeer interface {
	// Returns the PromptReady calls. Each one carries the user's answer to one
	// round.
	readies() <-chan request[readyArgs]
	// Returns the PromptDone calls. With each one, the prompter ends the prompt.
	dones() <-chan request[noArgs]
	// Returns a channel that closes when the prompter leaves the session bus.
	gone() <-chan struct{}
	// Relays one round of the dialog to the prompter. Errors when the prompter
	// fails it.
	perform(ctx context.Context, args performArgs) error
	// Closes the prompt on the prompter. Errors as perform does.
	stop(ctx context.Context) error
}

// The arguments of a PerformPrompt. They are relayed verbatim, so the
// dispatcher never sees the password that their exchange carries (ADR 0009).
type performArgs []any

// The arguments of a PromptReady. They are relayed verbatim, as performArgs
// are (ADR 0009).
type readyArgs []any

type noArgs struct{}

// A call that waits for the prompt's answer.
type request[A any] struct {
	args    A
	answers chan error
}

func newRequest[A any](args A) request[A] {
	return request[A]{args: args, answers: make(chan error, 1)}
}

// Answers the call.
func (r request[A]) reply(err error) { r.answers <- err }

// Waits for the call's answer.
func (r request[A]) awaitReply() error { return <-r.answers }

// The prompt ended before it took a handed call.
var errEndedFirst = errors.New("the prompt ended before it took the call")

// Sends the call on the given channel and returns its answer. Errors with
// errEndedFirst when ended closes before the call is taken.
func (r request[A]) handTo(calls chan<- request[A], ended <-chan struct{}) error {
	select {
	case calls <- r:
		return r.awaitReply()
	case <-ended:
		return errEndedFirst
	}
}

// Relays one prompt between gnome-keyring and the session's prompter. Returns
// when either of them ends the prompt or leaves, or when the given context ends.
func mediate(ctx context.Context, keyring keyringPeer, prompters prompterName) {
	// Farewells go out even as the bridge closes.
	farewell := context.WithoutCancel(ctx)

	begin := keyring.begun()
	err := prompters.begin(ctx)
	begin.reply(err)
	if err != nil {
		return
	}

	// Any prompter may call back first.
	var prompter prompterPeer
	select {
	case prompter = <-prompters.pinned():
	case stop := <-keyring.stops():
		// A prompter that is gone has nothing left to stop.
		_ = prompters.stop(farewell)
		stop.reply(nil)
		return
	case <-keyring.gone():
		_ = prompters.stop(farewell)
		return
	case <-ctx.Done():
		_ = prompters.stop(farewell)
		return
	}

	for {
		// The prompter's turn: the dialog is up until the user answers.
		select {
		case ready := <-prompter.readies():
			ready.reply(keyring.ready(ctx, ready.args))
		case done := <-prompter.dones():
			done.reply(keyring.done(ctx))
			return
		case stop := <-keyring.stops():
			stop.reply(prompter.stop(ctx))
			return
		case <-prompter.gone():
			_ = keyring.done(farewell)
			return
		case <-keyring.gone():
			_ = prompter.stop(farewell)
			return
		case <-ctx.Done():
			_ = prompter.stop(farewell)
			return
		}

		// gnome-keyring's turn: the dialog waits for its next PerformPrompt.
		select {
		case perform := <-keyring.performs():
			perform.reply(prompter.perform(ctx, perform.args))
		case done := <-prompter.dones():
			done.reply(keyring.done(ctx))
			return
		case stop := <-keyring.stops():
			stop.reply(prompter.stop(ctx))
			return
		case <-prompter.gone():
			_ = keyring.done(farewell)
			return
		case <-keyring.gone():
			_ = prompter.stop(farewell)
			return
		case <-ctx.Done():
			_ = prompter.stop(farewell)
			return
		}
	}
}
