// Package logging provides audit logging for secret access operations.
package logging

import (
	"context"
	"log/slog"

	"github.com/godbus/dbus/v5"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// Writes one audit record per D-Bus call, through the default slog handler.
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

// Outcome of one D-Bus call, as its audit record names it.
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
}

// Starts the record of a call of the given method with the given arguments.
func (l *Logger) Call(method string, args ...slog.Attr) *Call {
	return &Call{l: l, method: method, attrs: args}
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
	case reply != nil && reply.Name == string(dbustypes.AccessDenied):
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
	c.l.LogAttrs(context.Background(), slog.LevelInfo, "dbus_call", attrs...)
}
