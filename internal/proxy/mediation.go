package proxy

import (
	"context"
	"errors"
)

// gnome-keyring, which opened the prompt, as the prompt reaches it.
type keyringPeer interface {
	// Returns the BeginPrompting that opened the prompt.
	begun() request[noArgs]
	// Returns the PerformPrompt calls, each one round of the dialog.
	performs() <-chan request[performArgs]
	// Returns the StopPrompting calls, each one closing the prompt.
	stops() <-chan request[noArgs]
	// Returns a channel that closes once gnome-keyring leaves.
	gone() <-chan struct{}
	// Relays the prompter's answer to gnome-keyring. Errors when gnome-keyring
	// fails it.
	ready(ctx context.Context, args readyArgs) error
	// Tells gnome-keyring that the prompt is done. Errors as ready does.
	done(ctx context.Context) error
}

// Whoever owns the prompter's name on the session bus, before the prompt is
// pinned to one prompter.
type prompterName interface {
	// Opens the prompt with the owner of the name, starting a prompter when
	// nobody owns it. Errors when no prompter takes it.
	begin(ctx context.Context) error
	// Returns a channel that yields the prompter whose callback came first.
	pinned() <-chan prompterPeer
	// Closes the prompt on the owner of the name, starting none. Errors as
	// begin does.
	stop(ctx context.Context) error
}

// The prompter that the prompt is pinned to.
type prompterPeer interface {
	// Returns the PromptReady calls, each the user's answer to one round.
	readies() <-chan request[readyArgs]
	// Returns the PromptDone calls, each the prompter ending the prompt.
	dones() <-chan request[noArgs]
	// Returns a channel that closes once the prompter leaves.
	gone() <-chan struct{}
	// Relays one round of the dialog to the prompter. Errors when the prompter
	// fails it.
	perform(ctx context.Context, args performArgs) error
	// Closes the prompt on the prompter. Errors as perform does.
	stop(ctx context.Context) error
}

// The arguments of a PerformPrompt, relayed unread: the exchange in them
// carries the encrypted password (ADR 0009).
type performArgs []any

// The arguments of a PromptReady, relayed unread as performArgs are (ADR 0009).
type readyArgs []any

// The arguments of a call that the prompt relays without any.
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
// errEndedFirst when the given ended closes first.
func (r request[A]) handTo(calls chan<- request[A], ended <-chan struct{}) error {
	select {
	case calls <- r:
		return r.awaitReply()
	case <-ended:
		return errEndedFirst
	}
}

// Relays one prompt between gnome-keyring and the session's prompter until one
// of them ends it, one leaves, or the given context ends with the bridge. The
// prompt stays with the prompter whose callback comes first, so a prompter that
// takes the name later changes nothing for it.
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
