package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// Serves a push route's handler as if the gate had let c in.
func servePushAs(handle http.HandlerFunc, method string, c caller) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	handle(rr, withCaller(httptest.NewRequest(method, apiclient.PathPush, strings.NewReader(subscriptionJSON)), c))
	return rr
}

func TestBrowserSetsAndDeletesItsPushSubscription(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	var sub push.Subscription
	require.NoError(t, json.Unmarshal([]byte(subscriptionJSON), &sub))

	subscribed := decodeResponse[ActionResponse](t, serveRouted(h, http.MethodPut, apiclient.PathPush, strings.NewReader(subscriptionJSON), byCookie(cookie)), http.StatusOK)
	assert.Equal(t, ActionSubscribed, subscribed.Status)
	assert.Equal(t, []websession.PushTarget{{Session: "phone", Subscription: sub}}, pushTargets(t, h))

	unsubscribed := decodeResponse[ActionResponse](t, serveRouted(h, http.MethodDelete, apiclient.PathPush, nil, byCookie(cookie)), http.StatusOK)
	assert.Equal(t, ActionUnsubscribed, unsubscribed.Status)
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

// A store that fails after the gate let the request in answers 500 with a
// fixed body.
func TestPushSubscriptionStoreFailureAnswersAFixedBody(t *testing.T) {
	h := newTestSessionHandlers(t)
	browser := browserCaller{h.sessions, "phone", ""}
	require.NoError(t, h.sessions.Close())

	for name, handle := range map[string]http.HandlerFunc{
		http.MethodPut:    h.HandlePushSubscribe,
		http.MethodDelete: h.HandlePushUnsubscribe,
	} {
		t.Run(name, func(t *testing.T) {
			assertErrorBody(t, servePushAs(handle, name, browser), http.StatusInternalServerError, errSessionStore.Error())
		})
	}
}

// A request whose session ends after the gate let it in answers 401, as the
// gate would answer its cookie.
func TestEndedSessionCannotSubscribe(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie, err := h.sessions.Start(t.Context(), "phone")
	require.NoError(t, err)
	require.NoError(t, h.sessions.Revoke(t.Context(), "phone"))

	rr := servePushAs(h.HandlePushSubscribe, http.MethodPut, browserCaller{h.sessions, "phone", cookie})
	requireStatus(t, rr, http.StatusUnauthorized)
	assert.Empty(t, pushTargets(t, h))
}
