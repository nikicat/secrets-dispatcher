package proxy

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/godbus/dbus/v5"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/logging"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
)

// The names of the prompter that gnome-keyring calls on its own bus to show an
// unlock dialog (ADR 0009).
const (
	systemPrompterName                            = "org.gnome.keyring.SystemPrompter"
	systemPrompterPath                            = "/org/gnome/keyring/Prompter"
	prompterInterface         dbustypes.Interface = "org.gnome.keyring.internal.Prompter"
	prompterCallbackInterface dbustypes.Interface = "org.gnome.keyring.internal.Prompter.Callback"
)

// Carries the backend gnome-keyring's unlock prompts from its private bus to
// the session's prompter on the session bus (ADR 0009). Each prompt stays with
// the prompter that accepted it, even when another prompter takes the name.
type prompterBridge struct {
	frontConn   *dbus.Conn // session bus: gnome-shell owns the real prompter
	backendConn *dbus.Conn // private bus: backend gnome-keyring lives here
	logger      *logging.Logger

	departures *departureRouter
	prompts    promptTable
	// Ends when the bridge closes, which ends every prompt.
	ctx    context.Context
	cancel context.CancelFunc
}

// Returns a bridge that holds the system prompter's name on the backend bus
// and serves it there (ADR 0009). Nil when another owner holds the name.
// Errors when the name cannot be claimed, departures cannot be watched, or the
// bridge cannot be exported.
func claimPrompterBridge(frontConn, backendConn *dbus.Conn, logger *logging.Logger) (*prompterBridge, error) {
	if (busDaemon{backendConn}).nameHasOwner(systemPrompterName) {
		return nil, nil
	}
	reply, err := backendConn.RequestName(systemPrompterName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return nil, fmt.Errorf("claim %s on backend bus: %w", systemPrompterName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		logger.Info("could not claim system prompter on backend bus; unlock dialogs use the fallback", "reply", reply)
		return nil, nil
	}
	departures, err := newDepartureRouter(frontConn, backendConn)
	if err != nil {
		busDaemon{backendConn}.releaseName(context.Background(), systemPrompterName)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &prompterBridge{
		frontConn:   frontConn,
		backendConn: backendConn,
		logger:      logger,
		departures:  departures,
		prompts:     promptTable{open: make(map[dbus.ObjectPath]*backendKeyring)},
		ctx:         ctx,
		cancel:      cancel,
	}
	if err := backendConn.Export(b, dbus.ObjectPath(systemPrompterPath), string(prompterInterface)); err != nil {
		cancel()
		b.departures.close()
		busDaemon{backendConn}.releaseName(context.Background(), systemPrompterName)
		return nil, fmt.Errorf("export prompter bridge: %w", err)
	}
	logger.Info("prompter bridge active: keyring unlock prompts forwarded to the session prompter")
	return b, nil
}

// --- Prompter interface (received from gnome-keyring on the backend bus) ---

// Opens a prompt with the session's prompter, which calls back a stand-in for
// gnome-keyring's callback object on the front connection, and relays the
// prompt between them. Errors when a prompt is already open at the callback,
// or no prompter takes the prompt.
func (b *prompterBridge) BeginPrompting(msg dbus.Message, callback dbus.ObjectPath) *dbus.Error {
	ctx, end := context.WithCancel(b.ctx)
	begin := newRequest(noArgs{})
	keyring := b.backendKeyring(ctx, senderOf(msg), callback, begin)
	if err := b.prompts.add(callback, keyring); err != nil {
		end()
		return dbustypes.ErrFailed(err)
	}
	prompters := b.sessionPrompters(ctx, callback)
	if err := prompters.export(); err != nil {
		end()
		b.prompts.done(callback)
		return dbustypes.ErrFailed(err)
	}
	go func() {
		defer b.prompts.done(callback)
		defer prompters.unexport()
		defer end()
		mediate(ctx, keyring, prompters)
	}()
	return asReply(begin.awaitReply())
}

// Returns the given gnome-keyring as the prompt at the callback reaches it,
// opened by the given BeginPrompting, until the given context ends.
func (b *prompterBridge) backendKeyring(ctx context.Context, keyring sender.UniqueName, callback dbus.ObjectPath, begin request[noArgs]) *backendKeyring {
	peer := busPeer{b.backendConn, keyring}
	return &backendKeyring{
		callback:     callback,
		logger:       b.logger,
		peer:         peer,
		target:       peer.object(callback),
		opening:      begin,
		left:         b.departures.watch(peer),
		performQueue: newCallQueue[performArgs](ctx.Done(), errPromptOver),
		stopQueue:    newCallQueue[noArgs](ctx.Done(), nil),
	}
}

// Returns the session bus's prompters as the prompt at the callback reaches
// them, until the given context ends.
func (b *prompterBridge) sessionPrompters(ctx context.Context, callback dbus.ObjectPath) *sessionPrompters {
	prompter := callTarget{conn: b.frontConn, name: systemPrompterName, path: systemPrompterPath}
	return &sessionPrompters{
		callback:   callback,
		logger:     b.logger,
		target:     prompter.noAutoStart(),
		conn:       b.frontConn,
		starter:    prompter,
		departures: b.departures,
		ctx:        ctx,
		pins:       make(chan prompterPeer, 1),
	}
}

// Relays one round of the prompt to its prompter, which shows the dialog and
// collects the reply. Errors when no prompt is open for the callback, or
// another caller opened it.
func (b *prompterBridge) PerformPrompt(msg dbus.Message, callback dbus.ObjectPath, promptType string, properties map[string]dbus.Variant, exchange string) *dbus.Error {
	k, ok := b.prompts.find(callback)
	if !ok {
		return errUnknownCallback
	}
	return k.takePerform(msg)
}

// Relays the end of the prompt to its prompter. A prompt that is already over
// has nothing to stop. Errors when another caller opened it.
func (b *prompterBridge) StopPrompting(msg dbus.Message, callback dbus.ObjectPath) *dbus.Error {
	k, ok := b.prompts.find(callback)
	if !ok {
		return nil
	}
	return k.takeStop(msg)
}

// Ends every prompt, telling its prompter, and gives the name back. Waits for
// the prompts until the given context ends.
func (b *prompterBridge) close(ctx context.Context) {
	b.prompts.close()
	b.cancel()
	ended := make(chan struct{})
	go func() {
		b.prompts.running.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-ctx.Done():
	}
	b.departures.close()
	busDaemon{b.backendConn}.releaseName(ctx, systemPrompterName)
}

// gnome-keyring as each open prompt reaches it, by the prompt's callback path.
// Its lock covers only adding, finding and removing a prompt.
type promptTable struct {
	mu     sync.Mutex
	open   map[dbus.ObjectPath]*backendKeyring
	closed bool
	// The goroutines of the prompts that were added.
	running sync.WaitGroup
}

// Adds the prompt and counts its goroutine as running. Errors when the table is
// closed or a prompt is already open at the same callback path.
func (t *promptTable) add(callback dbus.ObjectPath, k *backendKeyring) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("the prompter bridge is closed")
	}
	if _, ok := t.open[callback]; ok {
		return fmt.Errorf("a prompt is already open at %s", callback)
	}
	t.open[callback] = k
	t.running.Add(1)
	return nil
}

func (t *promptTable) find(callback dbus.ObjectPath) (*backendKeyring, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k, ok := t.open[callback]
	return k, ok
}

// Forgets the prompt at the given callback path once its goroutine has ended.
func (t *promptTable) done(callback dbus.ObjectPath) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.open, callback)
	t.running.Done()
}

// Refuses every prompt added from now on.
func (t *promptTable) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
}
