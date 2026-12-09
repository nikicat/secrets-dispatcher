// Package logging provides audit logging for secret access operations.
package logging

import (
	"context"
	"log/slog"
	"net/http"
	"slices"

	"github.com/godbus/dbus/v5"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Writes one audit record per D-Bus call or HTTP request, through the default
// slog handler.
type Logger struct {
	*slog.Logger
	client approval.ClientName
}

// Returns a logger whose records name the given client.
func New(client approval.ClientName) *Logger {
	return &Logger{
		Logger: slog.Default(),
		client: client,
	}
}

// Outcome of one D-Bus call or HTTP request, as its audit record names it.
type result string

const (
	resultOK     result = "ok"
	resultDenied result = "denied"
	resultError  result = "error"
	// The call was a write that an ignore rule dropped, and the client was told
	// it succeeded.
	resultIgnored result = "ignored"
)

// The audit record of one D-Bus call (ADR 0004 logs every attempt). The proxy
// starts it when the call comes in, adds what the call returns, and ends it
// once with the error it replies with.
type Call struct {
	l       *Logger
	method  string
	attrs   []slog.Attr
	ignored bool
	// The requests that the call made, oldest first.
	requests []approval.RequestID
}

// Starts the record of a call of the given method with the given arguments.
func (l *Logger) Call(method string, args ...slog.Attr) *Call {
	return &Call{l: l, method: method, attrs: args}
}

// Adds the request that the call made.
func (c *Call) Request(id approval.RequestID) { c.requests = append(c.requests, id) }

// Returns the attribute that lists the given requests, or none. An empty ID,
// which a disabled manager gives, names no request.
func requestIDs(ids []approval.RequestID) []slog.Attr {
	ids = slices.DeleteFunc(slices.Clone(ids), func(id approval.RequestID) bool { return id == "" })
	if len(ids) == 0 {
		return nil
	}
	return []slog.Attr{slog.Any("request_ids", ids)}
}

// Adds what the call returned.
func (c *Call) Add(attrs ...slog.Attr) { c.attrs = append(c.attrs, attrs...) }

// Records the call as a write that an ignore rule dropped (ADR 0005).
func (c *Call) Ignore() { c.ignored = true }

// Writes the record. The call's result is ok when it replies with no error
// (ignored after Ignore), denied when it replies with AccessDenied, and error
// otherwise.
func (c *Call) End(reply *dbus.Error) {
	res := resultOK
	switch {
	case dbustypes.AccessDenied.Is(reply):
		res = resultDenied
	case reply != nil:
		res = resultError
	case c.ignored:
		res = resultIgnored
	}
	attrs := append([]slog.Attr{
		slog.String("client", string(c.l.client)),
		slog.String("method", c.method),
		slog.String("result", string(res)),
	}, c.attrs...)
	if reply != nil {
		attrs = append(attrs, slog.String("error", reply.Error()))
	}
	c.l.LogAttrs(context.Background(), slog.LevelInfo, "dbus_call", append(attrs, requestIDs(c.requests)...)...)
}

// Records an HTTP request that made the given requests and got its upstream
// response.
func (l *Logger) HTTPForwarded(req *http.Request, ids []approval.RequestID, status int) {
	l.httpRequest(req, ids, resultOK, slog.Int("status", status))
}

// Records a refused HTTP request that made the given requests. Its result is
// denied when the status is 401 or 403, and error otherwise.
func (l *Logger) HTTPRefused(req *http.Request, ids []approval.RequestID, status int, reason string) {
	res := resultError
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		res = resultDenied
	}
	l.httpRequest(req, ids, res, slog.Int("status", status), slog.String("reason", reason))
}

// Records an HTTP request that made the given requests and whose upstream
// round trip failed.
func (l *Logger) HTTPFailed(req *http.Request, ids []approval.RequestID, err error) {
	l.httpRequest(req, ids, resultError, slog.Any("error", err))
}

// Writes the audit record of one HTTP request, since every attempt is logged
// (ADR 0004).
func (l *Logger) httpRequest(req *http.Request, ids []approval.RequestID, res result, attrs ...slog.Attr) {
	attrs = append([]slog.Attr{
		slog.String("client", string(l.client)),
		slog.String("method", req.Method),
		slog.String("url", approval.HTTPURL{URL: *req.URL}.Endpoint()),
		slog.String("result", string(res)),
	}, attrs...)
	l.LogAttrs(req.Context(), slog.LevelInfo, "http_request", append(attrs, requestIDs(ids)...)...)
}
