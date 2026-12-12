package proxy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Names a call in these tests. The call carries it as its only argument.
type callID int

const (
	beginID callID = iota + 1
	callA
	callB
	callC
	callD
	callE
)

var errPeer = errors.New("the peer failed the call")

type effectKind string

const (
	// The RPCs that mediate makes.
	beginsByName     effectKind = "prompters.begin"
	stopsByName      effectKind = "prompters.stop"
	performsOnPin    effectKind = "prompter.perform"
	stopsPin         effectKind = "prompter.stop"
	readiesToKeyring effectKind = "keyring.ready"
	donesToKeyring   effectKind = "keyring.done"
	// How a call was answered: by mediate, or after the prompt ended.
	answered       effectKind = "answered"
	answeredOverAt effectKind = "answered after the end"
	// What the test did, kept in the log for the invariants.
	handedAt       effectKind = "handed"
	keyringLeftAt  effectKind = "keyring left"
	prompterLeftAt effectKind = "prompter left"
	bridgeClosedAt effectKind = "bridge closed"
)

// Checks whether mediate makes it.
func (k effectKind) rpc() bool {
	switch k {
	case beginsByName, stopsByName, performsOnPin, stopsPin, readiesToKeyring, donesToKeyring:
		return true
	}
	return false
}

// Checks whether the RPC ends the prompt.
func (k effectKind) ends() bool {
	return k == stopsByName || k == stopsPin || k == donesToKeyring
}

// Checks whether the test made it, rather than mediate or a call.
func (k effectKind) marker() bool {
	return k == handedAt || k == keyringLeftAt || k == prompterLeftAt || k == bridgeClosedAt
}

// One thing that mediate did, an answer that a call got, or a marker.
type effect struct {
	kind effectKind
	call callID
	err  error
}

func (e effect) String() string { return fmt.Sprintf("%s %d %v", e.kind, e.call, e.err) }

var (
	beginByName   = effect{kind: beginsByName}
	stopByName    = effect{kind: stopsByName}
	stopPin       = effect{kind: stopsPin}
	doneToKeyring = effect{kind: donesToKeyring}
)

func performOnPin(id callID) effect       { return effect{kind: performsOnPin, call: id} }
func readyToKeyring(id callID) effect     { return effect{kind: readiesToKeyring, call: id} }
func answers(id callID, err error) effect { return effect{kind: answered, call: id, err: err} }
func answeredOver(id callID) effect       { return effect{kind: answeredOverAt, call: id} }
func idOf(args []any) callID              { return args[0].(callID) }

// Returns the effects in a fixed order.
func sortedEffects(effects []effect) []effect {
	return slices.SortedFunc(slices.Values(effects), func(a, b effect) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.call, b.call))
	})
}

// Stands in for gnome-keyring, the prompter's name and the pinned prompter:
// logs what mediate does with them, and holds each RPC until the test replies.
type fakePeers struct {
	mu  sync.Mutex
	log []effect
	// Takes the reply to the RPC that mediate waits on. Nil when none waits.
	inflight chan error
	pinned   bool
	// The prompter's PromptDone calls.
	doneIDs map[callID]bool

	// Closes when the prompt ends.
	ended        <-chan struct{}
	begin        request[noArgs]
	performCalls chan request[performArgs]
	stopCalls    chan request[noArgs]
	keyringLeft  chan struct{}
	pins         chan prompterPeer
	readyCalls   chan request[readyArgs]
	doneCalls    chan request[noArgs]
	prompterLeft chan struct{}
}

type (
	fakeKeyring   struct{ *fakePeers }
	fakePrompters struct{ *fakePeers }
	fakePin       struct{ *fakePeers }
)

var (
	_ keyringPeer  = fakeKeyring{}
	_ prompterName = fakePrompters{}
	_ prompterPeer = fakePin{}
)

func (f *fakePeers) record(e effect) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, e)
}

// Logs the RPC and waits for the test's reply, or for the given context to end.
func (f *fakePeers) rpc(ctx context.Context, e effect) error {
	reply := make(chan error)
	f.mu.Lock()
	f.log = append(f.log, e)
	f.inflight = reply
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inflight = nil
		f.mu.Unlock()
	}()
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *fakePeers) waiting() chan error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inflight
}

func (k fakeKeyring) begun() request[noArgs]                { return k.begin }
func (k fakeKeyring) performs() <-chan request[performArgs] { return k.performCalls }
func (k fakeKeyring) stops() <-chan request[noArgs]         { return k.stopCalls }
func (k fakeKeyring) gone() <-chan struct{}                 { return k.keyringLeft }
func (k fakeKeyring) ready(ctx context.Context, args readyArgs) error {
	return k.rpc(ctx, readyToKeyring(idOf(args)))
}
func (k fakeKeyring) done(ctx context.Context) error { return k.rpc(ctx, doneToKeyring) }

func (p fakePrompters) begin(ctx context.Context) error { return p.rpc(ctx, beginByName) }
func (p fakePrompters) pinned() <-chan prompterPeer     { return p.pins }
func (p fakePrompters) stop(ctx context.Context) error  { return p.rpc(ctx, stopByName) }

func (p fakePin) readies() <-chan request[readyArgs] { return p.readyCalls }
func (p fakePin) dones() <-chan request[noArgs]      { return p.doneCalls }
func (p fakePin) gone() <-chan struct{}              { return p.prompterLeft }
func (p fakePin) perform(ctx context.Context, args performArgs) error {
	return p.rpc(ctx, performOnPin(idOf(args)))
}
func (p fakePin) stop(ctx context.Context) error { return p.rpc(ctx, stopPin) }

// Hands a call to mediate on the given channel, as an adapter does, and logs
// its answer.
func handTo[A any](f *fakePeers, id callID, calls chan request[A], args A) {
	f.record(effect{kind: handedAt, call: id})
	call := newRequest(args)
	select {
	case calls <- call:
		f.record(answers(id, call.awaitReply()))
	case <-f.ended:
		f.record(answeredOver(id))
	}
}

// One prompt that mediate relays between fakePeers, inside a synctest bubble,
// so that each event is taken in full before the next.
type mediation struct {
	t           *testing.T
	peers       *fakePeers
	closeBridge context.CancelFunc
	exited      chan struct{}
	// How much of the log the test has seen.
	seen int
}

// Starts mediate on gnome-keyring's BeginPrompting. Call inside synctest.Test.
func startMediation(t *testing.T) *mediation {
	bridge, closeBridge := context.WithCancel(context.Background())
	ctx, end := context.WithCancel(bridge)
	f := &fakePeers{
		ended:        ctx.Done(),
		begin:        newRequest(noArgs{}),
		performCalls: make(chan request[performArgs]),
		stopCalls:    make(chan request[noArgs]),
		keyringLeft:  make(chan struct{}),
		pins:         make(chan prompterPeer, 1),
		readyCalls:   make(chan request[readyArgs]),
		doneCalls:    make(chan request[noArgs]),
		prompterLeft: make(chan struct{}),
		doneIDs:      map[callID]bool{},
	}
	m := &mediation{t: t, peers: f, closeBridge: closeBridge, exited: make(chan struct{})}
	go func() {
		defer close(m.exited)
		defer end()
		mediate(ctx, fakeKeyring{f}, fakePrompters{f})
	}()
	go func() { f.record(answers(beginID, f.begin.awaitReply())) }()
	return m
}

// Returns the effects logged since the previous effects(), without markers,
// once the bubble is idle. They come sorted, because the calls that one event
// releases answer in any order.
func (m *mediation) effects() []effect {
	synctest.Wait()
	m.peers.mu.Lock()
	defer m.peers.mu.Unlock()
	got := slices.DeleteFunc(slices.Clone(m.peers.log[m.seen:]), func(e effect) bool { return e.kind.marker() })
	m.seen = len(m.peers.log)
	return sortedEffects(got)
}

func (m *mediation) ended() bool {
	synctest.Wait()
	return isClosed(m.exited)
}

// Ends the prompt and lets every goroutine of the bubble finish.
func (m *mediation) finish() {
	m.closeBridge()
	m.settle()
	require.True(m.t, m.ended(), "mediate did not return once the bridge closed")
}

// Replies to the RPCs that mediate makes, one after another, until it waits
// for something else.
func (m *mediation) settle() {
	for range 100 {
		synctest.Wait()
		reply := m.peers.waiting()
		if reply == nil {
			return
		}
		reply <- nil
	}
	m.t.Fatal("mediate kept making RPCs")
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Something the test does to the prompt.
type event func(m *mediation)

// The reply to the RPC that mediate waits on.
func replies(err error) event {
	return func(m *mediation) {
		reply := m.peers.waiting()
		require.NotNil(m.t, reply, "no RPC waits for a reply")
		reply <- err
	}
}

func keyringPerforms(id callID) event {
	return func(m *mediation) { go handTo(m.peers, id, m.peers.performCalls, performArgs{id}) }
}

func keyringStops(id callID) event {
	return func(m *mediation) { go handTo(m.peers, id, m.peers.stopCalls, noArgs{}) }
}

// A callback from the prompter, the first of which pins it, as the adapter does.
func prompterReadies(id callID) event {
	return func(m *mediation) {
		m.peers.pin()
		go handTo(m.peers, id, m.peers.readyCalls, readyArgs{id})
	}
}

func prompterDones(id callID) event {
	return func(m *mediation) {
		m.peers.pin()
		m.peers.markDone(id)
		go handTo(m.peers, id, m.peers.doneCalls, noArgs{})
	}
}

// Hands mediate the pinned prompter, once per prompt.
func (f *fakePeers) pin() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pinned {
		f.pinned = true
		f.pins <- fakePin{f}
	}
}

func (f *fakePeers) markDone(id callID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doneIDs[id] = true
}

// Closes the channel and logs the marker unless it is closed already.
func leaves(ch func(*fakePeers) chan struct{}, marker effectKind) event {
	return func(m *mediation) {
		if c := ch(m.peers); !isClosed(c) {
			m.peers.record(effect{kind: marker})
			close(c)
		}
	}
}

var (
	keyringLeaves  = leaves(func(f *fakePeers) chan struct{} { return f.keyringLeft }, keyringLeftAt)
	prompterLeaves = leaves(func(f *fakePeers) chan struct{} { return f.prompterLeft }, prompterLeftAt)
	bridgeCloses   = event(func(m *mediation) {
		m.peers.record(effect{kind: bridgeClosedAt})
		m.closeBridge()
	})
)

// One event and what mediate must do on it.
type step struct {
	event event
	want  []effect
}

func then(prefix []step, more ...step) []step {
	return append(slices.Clone(prefix), more...)
}

// The prompt at each stage of the protocol, from its start, where
// BeginPrompting went to the prompter's name and waits for its reply.
var (
	// Begin answered: waiting for the first callback, which pins the prompter.
	begun = []step{{replies(nil), []effect{answers(beginID, nil)}}}
	// The prompter's first PromptReady relayed, waiting for gnome-keyring.
	relayingFirstReady = then(begun, step{prompterReadies(callA), []effect{readyToKeyring(callA)}})
	// gnome-keyring's turn.
	keyringTurn = then(relayingFirstReady, step{replies(nil), []effect{answers(callA, nil)}})
	// A PerformPrompt relayed, waiting for the prompter.
	performing = then(keyringTurn, step{keyringPerforms(callB), []effect{performOnPin(callB)}})
	// The prompter's turn.
	prompterTurn = then(performing, step{replies(nil), []effect{answers(callB, nil)}})
)

// Returns the cases that end the prompt at the given stage by a departure or
// the bridge closing. Each waits for the farewell's reply.
func farewellCases(stage string, from []step) []mediationCase {
	return []mediationCase{
		{stage + ": gnome-keyring leaves", then(from,
			step{keyringLeaves, []effect{stopPin}},
			step{replies(nil), nil},
		), returns},
		{stage + ": the bridge closes", then(from,
			step{bridgeCloses, []effect{stopPin}},
			step{replies(nil), nil},
		), returns},
		{stage + ": the prompter leaves", then(from,
			step{prompterLeaves, []effect{doneToKeyring}},
			step{replies(nil), nil},
		), returns},
	}
}

// A scenario that drives mediate from its start.
type mediationCase struct {
	name    string
	steps   []step
	outcome outcome
}

// Whether mediate returned after the last step.
type outcome bool

const (
	returns   outcome = true
	continues outcome = false
)

// Checks each branch of mediate, stage by stage, from its start to its end.
func TestMediate(t *testing.T) {
	tests := []mediationCase{
		{"begin fails", []step{{replies(errPeer), []effect{answers(beginID, errPeer)}}}, returns},
		{"the bridge closes during begin", []step{{bridgeCloses, []effect{answers(beginID, context.Canceled)}}}, returns},

		// Before the pin.
		{"stop before the pin goes to the name", then(begun,
			step{keyringStops(callB), []effect{stopByName}},
			step{replies(errPeer), []effect{answers(callB, nil)}},
		), returns},
		{"gnome-keyring leaves before the pin", then(begun,
			step{keyringLeaves, []effect{stopByName}},
			step{replies(nil), nil},
		), returns},
		{"the bridge closes before the pin", then(begun,
			step{bridgeCloses, []effect{stopByName}},
			step{replies(nil), nil},
		), returns},
		{"a prompter leaving before the pin is not watched", then(begun,
			step{prompterLeaves, nil},
			step{keyringStops(callB), []effect{stopByName}},
		), continues},
		{"the first callback is PromptDone", then(begun,
			step{prompterDones(callA), []effect{doneToKeyring}},
			step{replies(errPeer), []effect{answers(callA, errPeer)}},
		), returns},
		{"a PerformPrompt before the pin waits for its turn", then(begun,
			step{keyringPerforms(callB), nil},
			step{prompterReadies(callA), []effect{readyToKeyring(callA)}},
			step{replies(nil), []effect{answers(callA, nil), performOnPin(callB)}},
			step{replies(nil), []effect{answers(callB, nil)}},
		), continues},

		// The prompter's turn.
		{"two rounds", then(prompterTurn,
			step{prompterReadies(callC), []effect{readyToKeyring(callC)}},
			step{replies(nil), []effect{answers(callC, nil)}},
			step{keyringPerforms(callD), []effect{performOnPin(callD)}},
			step{replies(nil), []effect{answers(callD, nil)}},
		), continues},
		{"a failed PromptReady still passes the turn", then(relayingFirstReady,
			step{replies(errPeer), []effect{answers(callA, errPeer)}},
			step{keyringPerforms(callB), []effect{performOnPin(callB)}},
		), continues},
		{"PromptDone in the prompter's turn", then(prompterTurn,
			step{prompterDones(callC), []effect{doneToKeyring}},
			step{replies(errPeer), []effect{answers(callC, errPeer)}},
		), returns},
		{"StopPrompting in the prompter's turn", then(prompterTurn,
			step{keyringStops(callC), []effect{stopPin}},
			step{replies(errPeer), []effect{answers(callC, errPeer)}},
		), returns},
		{"a PerformPrompt in the prompter's turn waits, and the end answers it", then(prompterTurn,
			step{keyringPerforms(callC), nil},
			step{prompterDones(callD), []effect{doneToKeyring}},
			step{replies(nil), []effect{answers(callD, nil), answeredOver(callC)}},
		), returns},

		// gnome-keyring's turn.
		{"a failed PerformPrompt still passes the turn", then(performing,
			step{replies(errPeer), []effect{answers(callB, errPeer)}},
			step{prompterReadies(callC), []effect{readyToKeyring(callC)}},
		), continues},
		{"PromptDone in gnome-keyring's turn", then(keyringTurn,
			step{prompterDones(callB), []effect{doneToKeyring}},
			step{replies(nil), []effect{answers(callB, nil)}},
		), returns},
		{"StopPrompting in gnome-keyring's turn", then(keyringTurn,
			step{keyringStops(callB), []effect{stopPin}},
			step{replies(nil), []effect{answers(callB, nil)}},
		), returns},
		{"a PromptReady in gnome-keyring's turn waits for its turn", then(keyringTurn,
			step{prompterReadies(callB), nil},
			step{keyringPerforms(callC), []effect{performOnPin(callC)}},
			step{replies(nil), []effect{answers(callC, nil), readyToKeyring(callB)}},
			step{replies(nil), []effect{answers(callB, nil)}},
		), continues},

		// Relays in flight.
		{"the bridge closes during a relay", then(performing,
			step{bridgeCloses, []effect{answers(callB, context.Canceled), stopPin}},
			step{replies(nil), nil},
		), returns},
		{"gnome-keyring leaves during a relay, which still finishes", then(performing,
			step{keyringLeaves, nil},
			step{replies(nil), []effect{answers(callB, nil), stopPin}},
			step{replies(nil), nil},
		), returns},
		{"the prompter leaves during a relay, which still finishes", then(relayingFirstReady,
			step{prompterLeaves, nil},
			step{replies(nil), []effect{answers(callA, nil), doneToKeyring}},
			step{replies(nil), nil},
		), returns},
		{"a farewell outlives the bridge", then(keyringTurn,
			step{keyringLeaves, []effect{stopPin}},
			step{bridgeCloses, nil},
			step{replies(nil), nil},
		), returns},

		// After the end.
		{"calls after the end", then(keyringTurn,
			step{keyringStops(callB), []effect{stopPin}},
			step{replies(nil), []effect{answers(callB, nil)}},
			step{keyringPerforms(callC), []effect{answeredOver(callC)}},
			step{keyringStops(callD), []effect{answeredOver(callD)}},
			step{prompterReadies(callE), []effect{answeredOver(callE)}},
		), returns},
	}
	tests = append(tests, farewellCases("gnome-keyring's turn", keyringTurn)...)
	tests = append(tests, farewellCases("the prompter's turn", prompterTurn)...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := startMediation(t)
				require.Equal(t, []effect{beginByName}, m.effects(), "at the start")
				for i, s := range tt.steps {
					s.event(m)
					assert.Equal(t, sortedEffects(s.want), m.effects(), "step %d", i)
				}
				assert.Equal(t, tt.outcome, outcome(m.ended()), "whether mediate returned")
				m.finish()
			})
		})
	}
}

// Drives mediate with random events and checks the invariants of the prompt
// on what it did.
func TestMediateRandomly(t *testing.T) {
	for seed := range uint64(500) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runRandomMediation(t, rand.New(rand.NewPCG(seed, 0x5eed)))
			})
		})
	}
}

func runRandomMediation(t *testing.T, rng *rand.Rand) {
	m := startMediation(t)
	next := callA
	newID := func() callID { next++; return next }
	for range 3 + rng.IntN(25) {
		synctest.Wait()
		randomEvent(m, rng, newID)
	}
	// A departure or the bridge closing ends the prompt once its RPCs return.
	m.settle()
	if m.peers.mustEnd() {
		require.True(t, m.ended(), "mediate went on after a departure:\n%v", m.peers.snapshot())
	}
	m.finish()
	m.peers.checkInvariants(t)
}

func randomEvent(m *mediation, rng *rand.Rand, newID func() callID) {
	if reply := m.peers.waiting(); reply != nil && rng.IntN(2) == 0 {
		reply <- []error{nil, errPeer}[rng.IntN(2)]
		return
	}
	total := 0
	for _, e := range randomEvents {
		total += e.weight
	}
	pick := rng.IntN(total)
	for _, e := range randomEvents {
		if pick < e.weight {
			e.event(newID())(m)
			return
		}
		pick -= e.weight
	}
}

// The events of a random prompt, each with how often it comes.
var randomEvents = []struct {
	weight int
	event  func(id callID) event
}{
	{6, keyringPerforms},
	{1, keyringStops},
	{12, prompterReadies},
	{1, prompterDones},
	{1, func(callID) event { return keyringLeaves }},
	{1, func(callID) event { return prompterLeaves }},
	{1, func(callID) event { return bridgeCloses }},
}

func (f *fakePeers) snapshot() []effect {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

// Checks whether the prompt must have ended: gnome-keyring left, the bridge
// closed, or the prompter left after it called back and so pinned the prompt.
func (f *fakePeers) mustEnd() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := func(k effectKind) bool {
		return slices.ContainsFunc(f.log, func(e effect) bool { return e.kind == k })
	}
	return seen(keyringLeftAt) || seen(bridgeClosedAt) || seen(prompterLeftAt) && f.pinned
}

// Checks the invariants of a prompt that ended on what it did.
func (f *fakePeers) checkInvariants(t *testing.T) {
	t.Helper()
	log := f.snapshot()
	handed := map[callID]int{beginID: 1}
	answeredTimes := map[callID]int{}
	var rpcs []effect
	var prompterLeft, doneWhilePrompterStayed, prompterDoneTaken bool
	for _, e := range log {
		switch e.kind {
		case handedAt:
			handed[e.call]++
		case answered:
			answeredTimes[e.call]++
			prompterDoneTaken = prompterDoneTaken || f.doneIDs[e.call]
		case answeredOverAt:
			answeredTimes[e.call]++
		case prompterLeftAt:
			prompterLeft = true
		case donesToKeyring:
			doneWhilePrompterStayed = doneWhilePrompterStayed || !prompterLeft
		}
		if e.kind.rpc() {
			rpcs = append(rpcs, e)
		}
	}
	assert.Equal(t, handed, answeredTimes, "a call was not answered exactly once:\n%v", log)

	require.NotEmpty(t, rpcs)
	assert.Equal(t, beginByName, rpcs[0], "the first RPC is not BeginPrompting by name")
	for i, e := range rpcs[1:] {
		assert.NotEqual(t, beginsByName, e.kind, "BeginPrompting went out twice")
		if e.kind == stopsByName {
			assert.Zero(t, i, "a stop by name came after the pin:\n%v", log)
		}
		if e.kind.ends() {
			assert.Len(t, rpcs, i+2, "RPCs went out after %s ended the prompt:\n%v", e.kind, log)
		}
	}
	dones := slices.DeleteFunc(slices.Clone(rpcs), func(e effect) bool { return e.kind != donesToKeyring })
	assert.LessOrEqual(t, len(dones), 1, "PromptDone reached gnome-keyring twice")
	if doneWhilePrompterStayed {
		assert.True(t, prompterDoneTaken, "a PromptDone reached gnome-keyring while the prompter stayed, and not its own:\n%v", log)
	}
}
