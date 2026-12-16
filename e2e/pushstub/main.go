// A push service for the e2e tests (ADR 0025). Firefox connects to it as
// dom.push.serverURL, and it delivers each Web Push that the daemon posts to the
// browser that registered the endpoint. It prints its ready record on stdout.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/nikicat/secrets-dispatcher/internal/randhex"
)

// Firefox's push client speaks this WebSocket subprotocol.
const subprotocol = "push-notification"

const (
	browserPath    = "/"
	endpointPrefix = "/push/"
	countsPath     = "/counts"
	holdPath       = "/hold"
	releasePath    = "/release"
)

// The route wildcard that holds a posted push's channel.
const channelWildcard = "channel"

// The ID under which a browser registers a push subscription.
type channelID string

// The type of a message of Firefox's push protocol. A ping has none.
type messageType string

const (
	ping         messageType = ""
	hello        messageType = "hello"
	register     messageType = "register"
	unregister   messageType = "unregister"
	notification messageType = "notification"
)

// A message a browser sends the stub.
type request struct {
	MessageType messageType `json:"messageType,omitempty"`
	ChannelID   channelID   `json:"channelID,omitempty"`
}

// A message the stub sends a browser: a reply to a request, or a notification.
type reply struct {
	MessageType  messageType  `json:"messageType,omitempty"`
	UAID         string       `json:"uaid,omitempty"`
	ChannelID    channelID    `json:"channelID,omitempty"`
	Status       int          `json:"status,omitempty"`
	PushEndpoint string       `json:"pushEndpoint,omitempty"`
	UseWebPush   bool         `json:"use_webpush,omitempty"`
	Version      string       `json:"version,omitempty"`
	Data         string       `json:"data,omitempty"`
	Headers      *pushHeaders `json:"headers,omitempty"`
}

type pushHeaders struct {
	Encoding string `json:"encoding"`
}

// The handler of each request type that gets a reply.
var handlers = map[messageType]func(*stub, *websocket.Conn, request) reply{
	ping:       (*stub).ping,
	hello:      (*stub).hello,
	register:   (*stub).register,
	unregister: (*stub).unregister,
}

type stub struct {
	base      url.URL
	hellos    atomic.Int64
	received  atomic.Int64
	delivered atomic.Int64
	hold      holdWindow

	mu       sync.Mutex
	channels map[channelID]*websocket.Conn
}

// A Web Push that the daemon posted, for the browser that registered its channel.
type push struct {
	channel  channelID
	body     []byte
	encoding string
}

// Returns the notification that delivers p to its browser.
func (p push) notification() reply {
	return reply{MessageType: notification, ChannelID: p.channel, Version: rand.Text(),
		Data: base64.RawURLEncoding.EncodeToString(p.body), Headers: &pushHeaders{Encoding: p.encoding}}
}

// While the hold window is open, each posted push waits for the release instead
// of being delivered, in the order the pushes came.
type holdWindow struct {
	mu      sync.Mutex
	holding bool
	held    []push
}

func (q *holdWindow) open() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.holding = true
}

// Keeps p for the release while the window is open. Returns whether it kept p.
func (q *holdWindow) keep(p push) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.holding {
		q.held = append(q.held, p)
	}
	return q.holding
}

// Closes the window and returns the pushes it kept.
func (q *holdWindow) release() []push {
	q.mu.Lock()
	defer q.mu.Unlock()
	held := q.held
	q.holding, q.held = false, nil
	return held
}

// The error of a push whose channel no connected browser registered.
var errUnknownChannel = errors.New("unknown channel")

func newStub(addr net.Addr) *stub {
	return &stub{base: url.URL{Scheme: "http", Host: addr.String()}, channels: map[channelID]*websocket.Conn{}}
}

func (s *stub) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+browserPath+"{$}", s.serveBrowser)
	mux.HandleFunc("POST "+endpointPrefix+"{"+channelWildcard+"}", s.servePush)
	mux.HandleFunc("GET "+countsPath, s.serveCounts)
	mux.HandleFunc("POST "+holdPath, s.serveHold)
	mux.HandleFunc("POST "+releasePath, s.serveRelease)
	return mux
}

// Where a test finds the stub, printed as one JSON line once it listens.
type ready struct {
	// Where Firefox's push client connects.
	ServerURL string `json:"serverURL"`
	// Answers a GET with the counts.
	CountsURL string `json:"countsURL"`
	// Opens the hold window on a POST.
	HoldURL string `json:"holdURL"`
	// Closes the hold window on a POST.
	ReleaseURL string `json:"releaseURL"`
}

func (s *stub) ready() ready {
	server := s.base
	server.Scheme = "ws"
	return ready{
		ServerURL:  server.JoinPath(browserPath).String(),
		CountsURL:  s.url(countsPath),
		HoldURL:    s.url(holdPath),
		ReleaseURL: s.url(releasePath),
	}
}

func (s *stub) url(elem ...string) string {
	return s.base.JoinPath(elem...).String()
}

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	s := newStub(l.Addr())
	if err := json.NewEncoder(os.Stdout).Encode(s.ready()); err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(l, s.routes()))
}

// Serves one browser's connection until it closes, then forgets its channels.
func (s *stub) serveBrowser(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	defer s.forget(conn)
	for {
		var m request
		if err := wsjson.Read(r.Context(), conn, &m); err != nil {
			return
		}
		if out, ok := s.answer(conn, m); ok {
			if err := wsjson.Write(r.Context(), conn, out); err != nil {
				return
			}
		}
	}
}

// Returns the reply to a browser's request, of the request's type. An ack, or
// a request of another type, needs no reply.
func (s *stub) answer(conn *websocket.Conn, m request) (reply, bool) {
	handle, ok := handlers[m.MessageType]
	if !ok {
		return reply{}, false
	}
	r := handle(s, conn, m)
	r.MessageType = m.MessageType
	return r, true
}

func (s *stub) ping(*websocket.Conn, request) reply {
	return reply{}
}

func (s *stub) hello(*websocket.Conn, request) reply {
	s.hellos.Add(1)
	return reply{UAID: newUAID(), Status: http.StatusOK, UseWebPush: true}
}

func (s *stub) register(conn *websocket.Conn, m request) reply {
	s.mu.Lock()
	s.channels[m.ChannelID] = conn
	s.mu.Unlock()
	return reply{ChannelID: m.ChannelID, Status: http.StatusOK, PushEndpoint: s.url(endpointPrefix, string(m.ChannelID))}
}

func (s *stub) unregister(_ *websocket.Conn, m request) reply {
	s.mu.Lock()
	delete(s.channels, m.ChannelID)
	s.mu.Unlock()
	return reply{ChannelID: m.ChannelID, Status: http.StatusOK}
}

func (s *stub) forget(conn *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.channels, func(_ channelID, c *websocket.Conn) bool { return c == conn })
}

// Delivers a posted push, or keeps it while the hold window is open. Answers 410
// for errUnknownChannel, as a push service does.
func (s *stub) servePush(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.received.Add(1)
	p := push{channel: channelID(r.PathValue(channelWildcard)), body: body, encoding: r.Header.Get("Content-Encoding")}
	if s.hold.keep(p) {
		w.WriteHeader(http.StatusCreated)
		return
	}
	switch err := s.deliver(r.Context(), p); {
	case errors.Is(err, errUnknownChannel):
		http.Error(w, err.Error(), http.StatusGone)
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadGateway)
	default:
		w.WriteHeader(http.StatusCreated)
	}
}

// Delivers p to the browser that registered its channel, or errors with
// errUnknownChannel.
func (s *stub) deliver(ctx context.Context, p push) error {
	s.mu.Lock()
	conn := s.channels[p.channel]
	s.mu.Unlock()
	if conn == nil {
		return errUnknownChannel
	}
	// The caller's hang-up must not cancel the write, which would close the browser's connection.
	if err := wsjson.Write(context.WithoutCancel(ctx), conn, p.notification()); err != nil {
		return err
	}
	s.delivered.Add(1)
	return nil
}

func (s *stub) serveHold(w http.ResponseWriter, _ *http.Request) {
	s.hold.open()
	w.WriteHeader(http.StatusNoContent)
}

// Closes the hold window and delivers the pushes it kept. Answers 502 when one
// fails to reach its browser.
func (s *stub) serveRelease(w http.ResponseWriter, r *http.Request) {
	var errs []error
	for _, p := range s.hold.release() {
		errs = append(errs, s.deliver(r.Context(), p))
	}
	if err := errors.Join(errs...); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// What the stub has counted since it started.
type counts struct {
	// The hellos that browsers have sent.
	Hellos int64 `json:"hellos"`
	// The pushes that the daemon has posted.
	Received int64 `json:"received"`
	// The pushes that the stub has delivered to browsers.
	Delivered int64 `json:"delivered"`
}

func (s *stub) serveCounts(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(counts{Hellos: s.hellos.Load(), Received: s.received.Load(), Delivered: s.delivered.Load()})
}

// Returns a user agent id in the form Firefox expects: 32 hex digits.
func newUAID() string {
	id, err := randhex.String(16)
	if err != nil {
		panic(err) // crypto/rand.Read never fails since Go 1.24
	}
	return id
}
