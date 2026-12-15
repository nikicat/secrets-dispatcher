// pushstub is a push service for the e2e tests (ADR 0025). Firefox connects
// to it as dom.push.serverURL, and it hands each Web Push that the daemon posts
// to the browser that registered the endpoint, or holds it until a test
// releases it. It prints its ready record on stdout.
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
	ChannelID   string      `json:"channelID,omitempty"`
}

// A message the stub sends a browser: a reply to a request, or a notification.
type reply struct {
	MessageType  messageType  `json:"messageType,omitempty"`
	UAID         string       `json:"uaid,omitempty"`
	ChannelID    string       `json:"channelID,omitempty"`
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

// Returns the notification that hands a posted push body to a browser.
func newNotification(channel string, body []byte, encoding string) reply {
	return reply{MessageType: notification, ChannelID: channel, Version: rand.Text(),
		Data: base64.RawURLEncoding.EncodeToString(body), Headers: &pushHeaders{Encoding: encoding}}
}

// The handler of each request type that gets a reply.
var handlers = map[messageType]func(*stub, *websocket.Conn, request) reply{
	ping:       (*stub).ping,
	hello:      (*stub).hello,
	register:   (*stub).register,
	unregister: (*stub).unregister,
}

type stub struct {
	base     url.URL
	hellos   atomic.Int64
	received atomic.Int64
	pushes   atomic.Int64

	mu       sync.Mutex
	channels map[string]*websocket.Conn
	holding  bool
	// The pushes received while the stub holds them, in the order they came.
	held []push
}

// A Web Push that the daemon posted, for the browser that registered its channel.
type push struct {
	channel  string
	body     []byte
	encoding string
}

// The error of a push whose channel no connected browser registered.
var errUnknownChannel = errors.New("unknown channel")

func newStub(addr net.Addr) *stub {
	return &stub{base: url.URL{Scheme: "http", Host: addr.String()}, channels: map[string]*websocket.Conn{}}
}

func (s *stub) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+browserPath+"{$}", s.serveBrowser)
	mux.HandleFunc("POST "+endpointPrefix+"{channel}", s.servePush)
	mux.HandleFunc("GET "+countsPath, s.serveCounts)
	mux.HandleFunc("POST "+holdPath, s.serveHold)
	mux.HandleFunc("POST "+releasePath, s.serveRelease)
	return mux
}

// Where a test finds the stub, printed as one JSON line once it listens.
type ready struct {
	ServerURL  string `json:"serverURL"`
	CountsURL  string `json:"countsURL"`
	HoldURL    string `json:"holdURL"`
	ReleaseURL string `json:"releaseURL"`
}

func (s *stub) ready() ready {
	server := s.base
	server.Scheme = "ws"
	return ready{ServerURL: server.JoinPath(browserPath).String(), CountsURL: s.base.JoinPath(countsPath).String(),
		HoldURL: s.base.JoinPath(holdPath).String(), ReleaseURL: s.base.JoinPath(releasePath).String()}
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
	return reply{ChannelID: m.ChannelID, Status: http.StatusOK, PushEndpoint: s.base.JoinPath(endpointPrefix, m.ChannelID).String()}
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
	maps.DeleteFunc(s.channels, func(_ string, c *websocket.Conn) bool { return c == conn })
}

// Hands a posted push to the browser that registered its channel, or holds it
// while the stub holds pushes. Answers 410 for a channel that no connected
// browser registered, as a push service does.
func (s *stub) servePush(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.received.Add(1)
	p := push{channel: r.PathValue("channel"), body: body, encoding: r.Header.Get("Content-Encoding")}
	if s.hold(p) {
		w.WriteHeader(http.StatusCreated)
		return
	}
	// The poster's hang-up must not cancel the write, which would close the browser's connection.
	switch err := s.deliver(context.WithoutCancel(r.Context()), p); {
	case errors.Is(err, errUnknownChannel):
		http.Error(w, err.Error(), http.StatusGone)
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadGateway)
	default:
		w.WriteHeader(http.StatusCreated)
	}
}

// Keeps p for the release, and reports whether it did, which it does while
// the stub holds pushes.
func (s *stub) hold(p push) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holding {
		s.held = append(s.held, p)
	}
	return s.holding
}

// Hands p to the browser that registered its channel.
func (s *stub) deliver(ctx context.Context, p push) error {
	s.mu.Lock()
	conn := s.channels[p.channel]
	s.mu.Unlock()
	if conn == nil {
		return errUnknownChannel
	}
	if err := wsjson.Write(ctx, conn, newNotification(p.channel, p.body, p.encoding)); err != nil {
		return err
	}
	s.pushes.Add(1)
	return nil
}

// Holds every push received from now until the release.
func (s *stub) serveHold(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	s.holding = true
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// Hands the held pushes on in the order they came, and stops holding. Answers
// 502 when a push fails to reach its browser.
func (s *stub) serveRelease(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	held := s.held
	s.holding, s.held = false, nil
	s.mu.Unlock()
	var errs []error
	for _, p := range held {
		errs = append(errs, s.deliver(context.WithoutCancel(r.Context()), p))
	}
	if err := errors.Join(errs...); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// What the stub has counted since it started.
type counts struct {
	Hellos   int64 `json:"hellos"`
	Received int64 `json:"received"`
	Pushes   int64 `json:"pushes"`
}

func (s *stub) serveCounts(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(counts{Hellos: s.hellos.Load(), Received: s.received.Load(), Pushes: s.pushes.Load()})
}

// Returns a user agent id in the form Firefox expects: 32 hex digits.
func newUAID() string {
	id, err := randhex.String(16)
	if err != nil {
		panic(err) // crypto/rand.Read never fails since Go 1.24
	}
	return id
}
