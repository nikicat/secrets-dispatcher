// pushstub is a push service for the e2e tests (task Tr1t4w). Firefox connects
// to it as dom.push.serverURL, and it hands each Web Push that the daemon posts
// to the browser that registered the endpoint. It prints its address on stdout.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// Firefox's push client speaks this WebSocket subprotocol.
const subprotocol = "push-notification"

// The path under which each channel's push endpoint is served.
const endpointPrefix = "/push/"

// A message of Firefox's push protocol, in either direction.
type message struct {
	MessageType  string            `json:"messageType,omitempty"`
	UAID         string            `json:"uaid,omitempty"`
	ChannelID    string            `json:"channelID,omitempty"`
	Status       int               `json:"status,omitempty"`
	PushEndpoint string            `json:"pushEndpoint,omitempty"`
	UseWebPush   bool              `json:"use_webpush,omitempty"`
	Version      string            `json:"version,omitempty"`
	Data         string            `json:"data,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

// A browser connected to the stub.
type browser struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (b *browser) send(ctx context.Context, m message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return wsjson.Write(ctx, b.conn, m)
}

type stub struct {
	base string

	mu       sync.Mutex
	channels map[string]*browser
	hellos   int
}

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	s := &stub{base: "http://" + l.Addr().String(), channels: map[string]*browser{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.serveBrowser)
	mux.HandleFunc("POST "+endpointPrefix+"{channel}", s.servePush)
	mux.HandleFunc("GET /hellos", s.serveHellos)
	fmt.Println(l.Addr().String())
	log.Fatal(http.Serve(l, mux))
}

// Serves one browser's connection until it closes.
func (s *stub) serveBrowser(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	b := &browser{conn: conn}
	for {
		var m message
		if err := wsjson.Read(r.Context(), conn, &m); err != nil {
			s.forget(b)
			return
		}
		if reply, ok := s.answer(b, m); ok {
			if err := b.send(r.Context(), reply); err != nil {
				return
			}
		}
	}
}

// Returns the reply to a browser's message. An ack, or a message of another
// type, needs no reply.
func (s *stub) answer(b *browser, m message) (message, bool) {
	handle, ok := s.handlers()[m.MessageType]
	if !ok {
		return message{}, false
	}
	return handle(b, m), true
}

// Returns the handler of each message type that gets a reply. A ping is an
// empty message, and its reply is one too.
func (s *stub) handlers() map[string]func(*browser, message) message {
	return map[string]func(*browser, message) message{
		"":           func(*browser, message) message { return message{} },
		"hello":      s.hello,
		"register":   s.register,
		"unregister": s.unregister,
	}
}

func (s *stub) hello(_ *browser, _ message) message {
	s.mu.Lock()
	s.hellos++
	s.mu.Unlock()
	return message{MessageType: "hello", UAID: newUAID(), Status: http.StatusOK, UseWebPush: true}
}

func (s *stub) register(b *browser, m message) message {
	s.mu.Lock()
	s.channels[m.ChannelID] = b
	s.mu.Unlock()
	return message{MessageType: "register", ChannelID: m.ChannelID, Status: http.StatusOK,
		PushEndpoint: s.base + endpointPrefix + m.ChannelID}
}

func (s *stub) unregister(_ *browser, m message) message {
	s.mu.Lock()
	delete(s.channels, m.ChannelID)
	s.mu.Unlock()
	return message{MessageType: "unregister", ChannelID: m.ChannelID, Status: http.StatusOK}
}

func (s *stub) forget(b *browser) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.channels {
		if c == b {
			delete(s.channels, id)
		}
	}
}

// Hands a posted push to the browser that registered its channel. Answers 410
// for a channel that no connected browser registered, as a push service does.
func (s *stub) servePush(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("channel")
	s.mu.Lock()
	b := s.channels[id]
	s.mu.Unlock()
	if b == nil {
		http.Error(w, "unknown channel", http.StatusGone)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m := message{MessageType: "notification", ChannelID: id, Version: rand.Text(),
		Data: base64.RawURLEncoding.EncodeToString(body), Headers: map[string]string{"encoding": r.Header.Get("Content-Encoding")}}
	if err := b.send(r.Context(), m); err != nil && !errors.Is(err, context.Canceled) {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// Writes how many hellos browsers have sent, so a test can wait for the
// browser's push client before it subscribes.
func (s *stub) serveHellos(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	n := s.hellos
	s.mu.Unlock()
	_ = json.NewEncoder(w).Encode(n)
}

// Returns a user agent id in the form Firefox expects: 32 hex digits.
func newUAID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
