package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// A subscription's JSON as PushSubscription.toJSON gives it.
const subscriptionJSON = `{"endpoint":"https://push.example/v1/phone","keys":{` +
	`"p256dh":"BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",` +
	`"auth":"BTBZMqHH6r4Tts7J_aSIgg"}}`

func pushTargets(t *testing.T, h sessionHandlers) []websession.PushTarget {
	t.Helper()
	targets, err := h.sessions.PushTargets(t.Context())
	require.NoError(t, err)
	return targets
}

func TestBrowserSetsAndDeletesItsPushSubscription(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	var sub push.Subscription
	require.NoError(t, json.Unmarshal([]byte(subscriptionJSON), &sub))

	requireStatus(t, serveRouted(h, http.MethodPut, apiclient.PathPush, strings.NewReader(subscriptionJSON), byCookie(cookie)), http.StatusNoContent)
	assert.Equal(t, []websession.PushTarget{{Session: "phone", Subscription: sub}}, pushTargets(t, h))

	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.PathPush, nil, byCookie(cookie)), http.StatusNoContent)
	assert.Empty(t, pushTargets(t, h))
}

// The CLI has no browser to push to.
func TestMasterTokenHasNoPushSubscription(t *testing.T) {
	h := newTestSessionHandlers(t)

	requireStatus(t, serveRouted(h, http.MethodPut, apiclient.PathPush, strings.NewReader(subscriptionJSON), byToken(h.auth)), http.StatusForbidden)
	requireStatus(t, serveRouted(h, http.MethodDelete, apiclient.PathPush, nil, byToken(h.auth)), http.StatusForbidden)
}

func TestMalformedPushSubscriptionIsRejected(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")

	requireStatus(t, serveRouted(h, http.MethodPut, apiclient.PathPush, strings.NewReader(`{"endpoint":"https://push.example/v1/phone"}`), byCookie(cookie)), http.StatusBadRequest)
	requireStatus(t, serveRouted(h, http.MethodPut, apiclient.PathPush, strings.NewReader(subscriptionJSON), func(*http.Request) {}), http.StatusUnauthorized)
	assert.Empty(t, pushTargets(t, h))
}
