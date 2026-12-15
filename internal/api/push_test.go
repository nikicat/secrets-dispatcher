package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/push"
)

// A subscription's JSON as PushSubscription.toJSON gives it.
const subscriptionJSON = `{"endpoint":"https://push.example/v1/phone","keys":{` +
	`"p256dh":"BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",` +
	`"auth":"BTBZMqHH6r4Tts7J_aSIgg"}}`

func servePush(h sessionHandlers, method, body string, authorize func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, apiclient.PathPush, strings.NewReader(body))
	authorize(req)
	rr := httptest.NewRecorder()
	routes{&Handlers{}, h}.local().ServeHTTP(rr, req)
	return rr
}

func pushTargets(t *testing.T, h sessionHandlers) []approval.SessionName {
	t.Helper()
	targets, err := h.sessions.PushTargets(t.Context())
	require.NoError(t, err)
	names := make([]approval.SessionName, len(targets))
	for i, target := range targets {
		names[i] = target.Session
	}
	return names
}

func TestBrowserSetsAndDeletesItsPushSubscription(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	byCookie := func(r *http.Request) { r.Header.Set("Cookie", cookie) }

	requireStatus(t, servePush(h, http.MethodPut, subscriptionJSON, byCookie), http.StatusNoContent)
	targets, err := h.sessions.PushTargets(t.Context())
	require.NoError(t, err)
	require.Len(t, targets, 1)
	assert.Equal(t, approval.SessionName("phone"), targets[0].Session)
	assert.Equal(t, push.Endpoint("https://push.example/v1/phone"), targets[0].Subscription.Endpoint)

	requireStatus(t, servePush(h, http.MethodDelete, "", byCookie), http.StatusNoContent)
	assert.Empty(t, pushTargets(t, h))
}

// The CLI has no browser to push to.
func TestMasterTokenHasNoPushSubscription(t *testing.T) {
	h := newTestSessionHandlers(t)
	byToken := func(r *http.Request) { h.auth.Token().Authorize(r.Header) }

	requireStatus(t, servePush(h, http.MethodPut, subscriptionJSON, byToken), http.StatusForbidden)
	requireStatus(t, servePush(h, http.MethodDelete, "", byToken), http.StatusForbidden)
}

func TestMalformedPushSubscriptionIsRejected(t *testing.T) {
	h := newTestSessionHandlers(t)
	cookie := mintSession(t, h.gate, "phone")
	byCookie := func(r *http.Request) { r.Header.Set("Cookie", cookie) }

	requireStatus(t, servePush(h, http.MethodPut, `{"endpoint":"https://push.example/v1/phone"}`, byCookie), http.StatusBadRequest)
	requireStatus(t, servePush(h, http.MethodPut, subscriptionJSON, func(*http.Request) {}), http.StatusUnauthorized)
	assert.Empty(t, pushTargets(t, h))
}
