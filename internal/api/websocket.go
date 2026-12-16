package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
)

const (
	// Time allowed to write a message to the peer.
	writeWait = 10 * time.Second

	// How often to ping the peer and re-check its session, which bounds how long
	// an expired session keeps its WebSockets (ADR 0025).
	pingPeriod = 30 * time.Second

	// Maximum message size allowed from peer.
	maxMessageSize = 512
)

// The kind of a daemon WebSocket message.
type wsType string

// The part of every daemon WebSocket message that names its kind.
type wsHeader struct {
	Type wsType `json:"type"`
}

const (
	wsSnapshot           wsType = "snapshot"
	wsRequestCreated     wsType = "request_created"
	wsRequestResolved    wsType = "request_resolved"
	wsRequestExpired     wsType = "request_expired"
	wsRequestCancelled   wsType = "request_cancelled"
	wsHistoryEntry       wsType = "history_entry"
	wsRuleAdded          wsType = "rule_added"
	wsRuleRemoved        wsType = "rule_removed"
	wsClientConnected    wsType = "client_connected"
	wsClientDisconnected wsType = "client_disconnected"
)

// A message the daemon's WebSocket sends. It encodes as one flat JSON object,
// "type" and then the fields of its payload. The type is the payload's, so a
// message holds only the fields of its own type.
type WSMessage struct {
	payload wsPayload
}

// The fields of one type of WebSocket message.
type wsPayload interface {
	wsType() wsType
}

func (m WSMessage) Type() wsType { return m.payload.wsType() }

func (m WSMessage) MarshalJSON() ([]byte, error) {
	header, err := json.Marshal(wsHeader{Type: m.Type()})
	if err != nil {
		return nil, err
	}
	fields, err := json.Marshal(m.payload)
	if err != nil {
		return nil, err
	}
	if len(fields) == len("{}") {
		return header, nil
	}
	out := append(header[:len(header)-1], ',')
	return append(out, fields[1:]...), nil
}

// The state a WebSocket peer starts from. The lists have no omitempty, so they
// are always present in the JSON.
type snapshotMsg struct {
	Version             string                `json:"version,omitempty"`
	Requests            []PendingRequest      `json:"requests"`
	Clients             []proxy.ClientInfo    `json:"clients"`
	History             []HistoryEntry        `json:"history"`
	ConfigRules         []approval.ConfigRule `json:"config_rules"`
	MadeRules           []approval.MadeRule   `json:"made_rules"`
	NotificationDelayMS int                   `json:"notification_delay_ms,omitempty"`
}

type requestCreatedMsg struct {
	Request PendingRequest `json:"request"`
}

type requestEnd struct {
	ID     approval.RequestID  `json:"id"`
	Result approval.Resolution `json:"result"`
}

type requestResolvedMsg struct{ requestEnd }

type requestExpiredMsg struct{ requestEnd }

type requestCancelledMsg struct{ requestEnd }

type historyEntryMsg struct {
	HistoryEntry HistoryEntry `json:"history_entry"`
}

type ruleAddedMsg struct {
	Rule approval.MadeRule `json:"rule"`
}

type ruleRemovedMsg struct {
	ID approval.RuleID `json:"id"`
}

type clientConnectedMsg struct {
	Client proxy.ClientInfo `json:"client"`
}

type clientDisconnectedMsg struct {
	Client proxy.ClientInfo `json:"client"`
}

func (snapshotMsg) wsType() wsType           { return wsSnapshot }
func (requestCreatedMsg) wsType() wsType     { return wsRequestCreated }
func (requestResolvedMsg) wsType() wsType    { return wsRequestResolved }
func (requestExpiredMsg) wsType() wsType     { return wsRequestExpired }
func (requestCancelledMsg) wsType() wsType   { return wsRequestCancelled }
func (historyEntryMsg) wsType() wsType       { return wsHistoryEntry }
func (ruleAddedMsg) wsType() wsType          { return wsRuleAdded }
func (ruleRemovedMsg) wsType() wsType        { return wsRuleRemoved }
func (clientConnectedMsg) wsType() wsType    { return wsClientConnected }
func (clientDisconnectedMsg) wsType() wsType { return wsClientDisconnected }

// Serves the WebSocket connections of the web UI and broadcasts events to them.
type WSHandler struct {
	manager           *approval.Manager
	clientProvider    ClientProvider
	notificationDelay time.Duration
	pingPeriod        time.Duration

	// Active connections
	connsMu sync.RWMutex
	conns   map[*wsConnection]struct{}
}

func NewWSHandler(manager *approval.Manager, clientProvider ClientProvider, notificationDelay time.Duration) *WSHandler {
	return &WSHandler{
		manager:           manager,
		clientProvider:    clientProvider,
		notificationDelay: notificationDelay,
		pingPeriod:        pingPeriod,
		conns:             make(map[*wsConnection]struct{}),
	}
}

// One WebSocket connection.
type wsConnection struct {
	handler *WSHandler
	// The caller whose request opened the connection.
	by     caller
	conn   *websocket.Conn
	send   chan []byte
	ctx    context.Context
	cancel context.CancelFunc
}

var _ approval.Observer = (*wsConnection)(nil)

func (h *WSHandler) HandleWS(w http.ResponseWriter, r *http.Request) {
	// websocket.Accept's default Origin check keeps out pages on other
	// localhost ports (ADR 0006).
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		slog.Error("WebSocket accept failed", "error", err)
		return
	}

	conn.SetReadLimit(maxMessageSize)

	// The connection outlives the HTTP request, so it gets its own context.
	ctx, cancel := context.WithCancel(context.Background())
	wsc := &wsConnection{
		handler: h,
		by:      callerOf(r),
		conn:    conn,
		send:    make(chan []byte, 256),
		ctx:     ctx,
		cancel:  cancel,
	}

	h.attach(wsc)

	if err := wsc.sendSnapshot(); err != nil {
		slog.Error("Failed to send snapshot", "error", err)
		wsc.close()
		return
	}

	go wsc.writePump()
	go wsc.readPump()
}

// Registers the connection for broadcasts and approval events.
func (h *WSHandler) attach(wsc *wsConnection) {
	h.connsMu.Lock()
	h.conns[wsc] = struct{}{}
	h.connsMu.Unlock()

	h.manager.Subscribe(wsc)
}

// Undoes WSHandler.attach.
func (h *WSHandler) detach(wsc *wsConnection) {
	h.manager.Unsubscribe(wsc)

	h.connsMu.Lock()
	delete(h.conns, wsc)
	h.connsMu.Unlock()
}

// Closes the WebSockets that the given session opened.
func (h *WSHandler) closeSession(name approval.SessionName) {
	h.connsMu.RLock()
	var ended []*wsConnection
	for wsc := range h.conns {
		if wsc.by.user() == approval.User(name) {
			ended = append(ended, wsc)
		}
	}
	h.connsMu.RUnlock()
	for _, wsc := range ended {
		wsc.close()
	}
}

// Returns the messages that tell the WebSocket peer a request ended, in
// sending order. The last one carries the request's History entry.
func endedMessages(entry approval.HistoryEntry) []WSMessage {
	var msgs []WSMessage
	end := requestEnd{ID: entry.Request.ID, Result: entry.Decision.Resolution()}
	switch end.Result {
	case approval.ResolutionApproved, approval.ResolutionDenied:
		// A request settled at once was never pending.
		if entry.Decision.EndsPending() {
			msgs = append(msgs, WSMessage{requestResolvedMsg{end}})
		}
	case approval.ResolutionExpired:
		msgs = append(msgs, WSMessage{requestExpiredMsg{end}})
	case approval.ResolutionCancelled:
		msgs = append(msgs, WSMessage{requestCancelledMsg{end}})
	}
	return append(msgs, WSMessage{historyEntryMsg{convertHistoryEntry(entry)}})
}

func (wsc *wsConnection) RequestCreated(p approval.Pending) {
	wsc.sendAll(WSMessage{requestCreatedMsg{convertPending(p)}})
}

func (wsc *wsConnection) RequestEnded(entry approval.HistoryEntry) {
	wsc.sendAll(endedMessages(entry)...)
}

func (wsc *wsConnection) RuleAdded(rule approval.MadeRule) {
	wsc.sendAll(WSMessage{ruleAddedMsg{rule}})
}

func (wsc *wsConnection) RuleRemoved(rule approval.MadeRule) {
	wsc.sendAll(WSMessage{ruleRemovedMsg{ID: rule.ID}})
}

// Queues the messages in order, as wsConnection.queue does.
func (wsc *wsConnection) sendAll(msgs ...WSMessage) {
	for _, msg := range msgs {
		data, err := json.Marshal(msg)
		if err != nil {
			slog.Error("Failed to marshal WebSocket message", "error", err)
			continue
		}
		wsc.queue(data, msg.Type())
	}
}

// Queues an encoded message of the given type, or drops it with a warning when
// the peer is too slow to take it.
func (wsc *wsConnection) queue(data []byte, typ wsType) {
	select {
	case wsc.send <- data:
		slog.Debug("ws send", "type", typ)
	default:
		slog.Warn("WebSocket send buffer full, dropping message", "type", typ)
	}
}

// Sends the current state to the WebSocket peer.
func (wsc *wsConnection) sendSnapshot() error {
	h := wsc.handler

	requests := pendingRequests(h.manager)
	clients := h.clientProvider.Clients()
	history := historyEntries(h.manager)

	msg := WSMessage{snapshotMsg{
		Version:             BuildVersion,
		Requests:            requests,
		Clients:             clients,
		History:             history,
		ConfigRules:         h.manager.ListConfigRules(),
		MadeRules:           h.manager.ListMadeRules(),
		NotificationDelayMS: int(h.notificationDelay.Milliseconds()),
	}}

	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	// Written before writePump starts, so it bypasses the send channel and
	// always arrives first.
	slog.Debug("ws send snapshot", "requests", len(requests), "clients", len(clients), "history", len(history))
	return wsc.writeText(data, writeSnapshot)
}

// The kind of a write to the WebSocket peer, which the log of a failed write
// names.
type writeKind string

const (
	writeSnapshot writeKind = "snapshot"
	writeMessage  writeKind = "message"
	writePing     writeKind = "ping"
)

// Runs the given write to the WebSocket peer under the write deadline. Logs a
// failed write with the given kind, unless the connection was torn down.
func (wsc *wsConnection) write(op func(ctx context.Context) error, kind writeKind) error {
	ctx, cancel := context.WithTimeout(wsc.ctx, writeWait)
	defer cancel()
	err := op(ctx)
	if err != nil && !isConnClosedErr(err) {
		slog.Debug("WebSocket write failed", "op", kind, "error", err)
	}
	return err
}

// Writes the given encoded message to the WebSocket peer as one text frame.
func (wsc *wsConnection) writeText(data []byte, kind writeKind) error {
	return wsc.write(func(ctx context.Context) error {
		return wsc.conn.Write(ctx, websocket.MessageText, data)
	}, kind)
}

func (wsc *wsConnection) writePump() {
	ticker := time.NewTicker(wsc.handler.pingPeriod)
	defer func() {
		ticker.Stop()
		wsc.close()
	}()

	for {
		select {
		case <-wsc.ctx.Done():
			return

		case message := <-wsc.send:
			if wsc.writeText(message, writeMessage) != nil {
				return
			}

		case <-ticker.C:
			if !wsc.live() || wsc.write(wsc.conn.Ping, writePing) != nil {
				return
			}
		}
	}
}

// Reports whether the connection's caller still gets in, so that an expired
// session closes its WebSockets (ADR 0025). False when the check fails, which
// it logs.
func (wsc *wsConnection) live() bool {
	live, err := wsc.by.live(wsc.ctx)
	if err != nil {
		slog.Error("Check a WebSocket's session", "error", err)
	}
	return live
}

// Reads only to notice that the WebSocket peer closed the connection. The peer
// sends no messages.
func (wsc *wsConnection) readPump() {
	defer wsc.close()

	for {
		if _, _, err := wsc.conn.Read(wsc.ctx); err != nil {
			return
		}
	}
}

// Detaches the connection and ends it with a normal close frame. The close
// handshake runs on its own, and the pumps stop once it is done.
func (wsc *wsConnection) close() {
	wsc.handler.detach(wsc)
	go func() {
		wsc.conn.Close(websocket.StatusNormalClosure, "")
		wsc.cancel()
	}()
}

func pendingRequests(m *approval.Manager) []PendingRequest {
	pending := m.Pending()
	requests := make([]PendingRequest, len(pending))
	for i, p := range pending {
		requests[i] = convertPending(p)
	}
	return requests
}

func historyEntries(m *approval.Manager) []HistoryEntry {
	history := m.History()
	entries := make([]HistoryEntry, len(history))
	for i, entry := range history {
		entries[i] = convertHistoryEntry(entry)
	}
	return entries
}

// Checks whether err is expected teardown of the connection, which is not
// worth logging.
func isConnClosedErr(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		// The WebSocket peer broke the pipe or reset the connection.
		return true
	}
	return false
}

// Sends a client_connected message to all connections.
func (h *WSHandler) OnClientConnected(client proxy.ClientInfo) {
	h.broadcast(WSMessage{clientConnectedMsg{client}})
}

// Sends a client_disconnected message to all connections.
func (h *WSHandler) OnClientDisconnected(client proxy.ClientInfo) {
	h.broadcast(WSMessage{clientDisconnectedMsg{client}})
}

// Queues the given message on every connection, as wsConnection.queue does.
func (h *WSHandler) broadcast(msg WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		slog.Error("Failed to marshal broadcast message", "error", err)
		return
	}

	h.connsMu.RLock()
	defer h.connsMu.RUnlock()

	for wsc := range h.conns {
		wsc.queue(data, msg.Type())
	}
}
