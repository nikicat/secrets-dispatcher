// Package cli lists, shows and resolves requests over the daemon's API for
// the command line, and formats them as text or JSON.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/api"
	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

type Client struct {
	api apiclient.Client
}

func NewClient(serverAddr config.ListenAddr, token config.AuthToken) *Client {
	return &Client{api: apiclient.New(serverAddr.BaseURL(), token, &http.Client{Timeout: 10 * time.Second})}
}

// A request as the daemon's API sends it (ADR 0016), with its data kept as JSON.
type RequestRecord = api.Record[json.RawMessage]

type PendingEntry struct{ api.Pending[json.RawMessage] }

type HistoryEntry struct{ api.History[json.RawMessage] }

type Entry interface {
	Record() RequestRecord
	fmt.Stringer
}

func (e PendingEntry) Record() RequestRecord { return e.Pending.Record }
func (e HistoryEntry) Record() RequestRecord { return e.Request }

// Returns every pending request.
func (c *Client) Pending(ctx context.Context) ([]PendingEntry, error) {
	result, err := apiclient.GetJSON[api.PendingList[json.RawMessage]](ctx, c.api, apiclient.PathPending)
	entries := make([]PendingEntry, len(result.Requests))
	for i, r := range result.Requests {
		entries[i] = PendingEntry{r}
	}
	return entries, err
}

// Returns the resolved requests.
func (c *Client) History(ctx context.Context) ([]HistoryEntry, error) {
	result, err := apiclient.GetJSON[api.HistoryList[json.RawMessage]](ctx, c.api, apiclient.PathLog)
	entries := make([]HistoryEntry, len(result.Entries))
	for i, e := range result.Entries {
		entries[i] = HistoryEntry{e}
	}
	return entries, err
}

// A request ID as the user types it, whole or only its start.
type IDPrefix string

// Returns the pending request or History entry that the given prefix names,
// as matchID matches it.
func (c *Client) Find(ctx context.Context, prefix IDPrefix) (Entry, error) {
	requests, err := c.Pending(ctx)
	if err != nil {
		return nil, err
	}

	entries, err := c.History(ctx)
	if err != nil {
		return nil, err
	}

	candidates := make([]Entry, 0, len(requests)+len(entries))
	for _, req := range requests {
		candidates = append(candidates, req)
	}
	for _, e := range entries {
		candidates = append(candidates, e)
	}

	return matchID(prefix, candidates)
}

// What the user posts about a pending request: approve or deny.
type Verdict interface {
	// Returns the action on the request that posts the verdict.
	action() apiclient.Action
	resolution() approval.Resolution
}

// Approves a pending request.
type Approve struct{}

// Denies a pending request.
type Deny struct{}

func (Approve) action() apiclient.Action        { return apiclient.ActionApprove }
func (Approve) resolution() approval.Resolution { return approval.ResolutionApproved }
func (Deny) action() apiclient.Action           { return apiclient.ActionDeny }
func (Deny) resolution() approval.Resolution    { return approval.ResolutionDenied }

// Returns the live browser sessions (ADR 0025).
func (c *Client) Sessions(ctx context.Context) ([]websession.Session, error) {
	result, err := apiclient.GetJSON[api.SessionList](ctx, c.api, apiclient.PathSessions)
	return result.Sessions, err
}

// Ends the browser session named name, and closes its WebSockets. Errors when
// no live session has that name.
func (c *Client) Revoke(ctx context.Context, name approval.SessionName) error {
	return c.api.Delete(ctx, apiclient.PathSessions+"/"+url.PathEscape(string(name)))
}

// Resolves the pending request that the given prefix names with the given
// verdict, and returns the request's ID. The prefix matches as matchID does.
func (c *Client) Resolve(ctx context.Context, prefix IDPrefix, v Verdict) (approval.RequestID, error) {
	requests, err := c.Pending(ctx)
	if err != nil {
		return "", err
	}
	req, err := matchID(prefix, requests)
	if err != nil {
		return "", err
	}

	if err := c.api.PostAction(ctx, req.Record().ID, v.action()); err != nil {
		return "", err
	}
	return req.Record().ID, nil
}

// Returns the entry whose ID is the given prefix, or else the one entry whose
// ID starts with it. Errors when no entry matches, or when several do.
func matchID[T Entry](want IDPrefix, entries []T) (T, error) {
	var zero T
	var matches []T
	for _, entry := range entries {
		id := entry.Record().ID
		if id == approval.RequestID(want) {
			return entry, nil
		}
		if strings.HasPrefix(string(id), string(want)) {
			matches = append(matches, entry)
		}
	}

	switch len(matches) {
	case 0:
		return zero, fmt.Errorf("no request found matching: %s", want)
	case 1:
		return matches[0], nil
	default:
		return zero, fmt.Errorf("ambiguous ID %q matches %d requests", want, len(matches))
	}
}
