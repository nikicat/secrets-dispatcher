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
	// The approval requests that the call made, oldest first.
	requests []approval.RequestID
}

// Starts the record of a call of the given method with the given arguments.
func (l *Logger) Call(method string, args ...slog.Attr) *Call {
	return &Call{l: l, method: method, attrs: args}
}

// Adds an approval request that the call made.
func (c *Call) Request(id approval.RequestID) { c.requests = append(c.requests, id) }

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
	attrs := slices.Clip(c.attrs)
	if reply != nil {
		attrs = append(attrs, slog.String("error", reply.Error()))
	}
	c.l.record(context.Background(), "dbus_call", []slog.Attr{slog.String("method", c.method)}, res, c.requests, attrs...)
}

// The audit record of one HTTP request, which the proxy ends once with its
// outcome.
type HTTPRecord struct {
	l   *Logger
	req *http.Request
	// The approval requests that the HTTP request made, oldest first.
	requests []approval.RequestID
}

// Starts the record of the given HTTP request, which made the given approval
// requests.
func (l *Logger) HTTP(req *http.Request, requests []approval.RequestID) *HTTPRecord {
	return &HTTPRecord{l: l, req: req, requests: requests}
}

// Writes the record of a request that got its upstream response.
func (r *HTTPRecord) Forwarded(status int) {
	r.end(resultOK, slog.Int("status", status))
}

// Writes the record of a refused request. Its result is denied when the status
// is 401 or 403, and error otherwise.
func (r *HTTPRecord) Refused(status int, reason string) {
	res := resultError
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		res = resultDenied
	}
	r.end(res, slog.Int("status", status), slog.String("reason", reason))
}

// Writes the record of a request whose upstream round trip failed.
func (r *HTTPRecord) Failed(err error) {
	r.end(resultError, slog.Any("error", err))
}

func (r *HTTPRecord) end(res result, attrs ...slog.Attr) {
	subject := []slog.Attr{
		slog.String("method", r.req.Method),
		slog.String("url", approval.HTTPURL{URL: *r.req.URL}.Endpoint()),
	}
	r.l.record(r.req.Context(), "http_request", subject, res, r.requests, attrs...)
}

// Writes one audit record of what the subject attributes name. An empty request
// ID, which a disabled manager gives, is left out.
func (l *Logger) record(ctx context.Context, msg string, subject []slog.Attr, res result, requests []approval.RequestID, attrs ...slog.Attr) {
	all := append([]slog.Attr{slog.String("client", string(l.client))}, subject...)
	all = append(all, slog.String("result", string(res)))
	all = append(all, attrs...)
	requests = slices.DeleteFunc(slices.Clone(requests), func(id approval.RequestID) bool { return id == "" })
	if len(requests) > 0 {
		all = append(all, slog.Any("request_ids", requests))
	}
	l.LogAttrs(ctx, slog.LevelInfo, msg, all...)
}
