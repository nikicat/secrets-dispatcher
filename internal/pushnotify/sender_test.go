package pushnotify

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

var b64 = base64.RawURLEncoding

// A push as the fake push service received it.
type received struct {
	header http.Header
	body   []byte
}

// A push service that answers every push with status and hands it to the test.
type fakePushService struct {
	*httptest.Server
	pushes chan received
	// Lets the held pushes be answered.
	release func()
}

func newFakePushService(t *testing.T, status int) *fakePushService {
	f := newHeldPushService(t, status)
	f.release()
	return f
}

// Returns a push service that answers each push only once released, as the
// test ends at the latest.
func newHeldPushService(t *testing.T, status int) *fakePushService {
	answer := make(chan struct{})
	f := &fakePushService{pushes: make(chan received, 8), release: sync.OnceFunc(func() { close(answer) })}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.pushes <- received{r.Header.Clone(), body}
		<-answer
		w.WriteHeader(status)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakePushService) next(t *testing.T) received {
	t.Helper()
	select {
	case p := <-f.pushes:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no push arrived")
		return received{}
	}
}

// A subscribed browser: the keys that decrypt what is pushed to it.
type browser struct {
	key  *ecdh.PrivateKey
	auth []byte
}

func subscribe(t *testing.T, store *websession.Store, name approval.SessionName, endpoint string) browser {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	b := browser{key, make([]byte, 16)}
	_, _ = rand.Read(b.auth)
	cookie, err := store.Start(t.Context(), name)
	require.NoError(t, err)
	var sub push.Subscription
	require.NoError(t, json.Unmarshal(fmt.Appendf(nil, `{"endpoint":%q,"keys":{"p256dh":%q,"auth":%q}}`,
		endpoint, b64.EncodeToString(key.PublicKey().Bytes()), b64.EncodeToString(b.auth)), &sub))
	require.NoError(t, store.SetPushSubscription(t.Context(), cookie, sub))
	return b
}

// Returns the message's JSON in an aes128gcm body (RFC 8188) encrypted for the
// browser (RFC 8291).
func (b browser) decrypt(t *testing.T, body []byte) []byte {
	t.Helper()
	salt, idLen := body[:16], int(body[20])
	serverKey, ciphertext := body[21:21+idLen], body[21+idLen:]
	require.Equal(t, uint32(4096), binary.BigEndian.Uint32(body[16:20]))
	server, err := ecdh.P256().NewPublicKey(serverKey)
	require.NoError(t, err)
	shared, err := b.key.ECDH(server)
	require.NoError(t, err)

	info := append(append([]byte("WebPush: info\x00"), b.key.PublicKey().Bytes()...), serverKey...)
	ikm, err := hkdf.Key(sha256.New, shared, b.auth, string(info), 32)
	require.NoError(t, err)
	cek, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	require.NoError(t, err)
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	require.NoError(t, err)
	block, err := aes.NewCipher(cek)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	require.NoError(t, err)

	// The last record ends with the delimiter 2 and zero or more padding zeros.
	end := strings.LastIndexByte(string(plain), 2)
	require.GreaterOrEqual(t, end, 0)
	return plain[:end]
}

// Returns the message in a push to the browser, which must be an M.
func receive[M message](t *testing.T, b browser, p received) M {
	t.Helper()
	plain := b.decrypt(t, p.body)
	var m M
	var tag struct {
		Event event `json:"event"`
	}
	require.NoError(t, json.Unmarshal(plain, &tag))
	require.Equal(t, m.event(), tag.Event)
	require.NoError(t, json.Unmarshal(plain, &m))
	return m
}

// Checks the push's VAPID Authorization (RFC 8292): the daemon's public key
// and a JWT that it signed for the push service's origin.
func assertVAPID(t *testing.T, h http.Header, key push.VAPIDKey, origin string) {
	t.Helper()
	tokenPart, keyPart, ok := strings.Cut(strings.TrimPrefix(h.Get("Authorization"), "vapid t="), ", k=")
	require.True(t, ok, h.Get("Authorization"))
	assert.Equal(t, string(key.PublicKey()), keyPart)

	parts := strings.Split(tokenPart, ".")
	require.Len(t, parts, 3)
	raw, err := b64.DecodeString(keyPart)
	require.NoError(t, err)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	require.NoError(t, err)
	sig, err := b64.DecodeString(parts[2])
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.True(t, ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])), "VAPID JWT signature")

	claimsJSON, err := b64.DecodeString(parts[1])
	require.NoError(t, err)
	var claims struct {
		Aud string `json:"aud"`
		Sub string `json:"sub"`
	}
	require.NoError(t, json.Unmarshal(claimsJSON, &claims))
	assert.Equal(t, origin, claims.Aud)
	assert.Equal(t, subject, claims.Sub)
}

func openStore(t *testing.T) *websession.Store {
	t.Helper()
	s, err := websession.Open(t.Context(), websession.File(filepath.Join(t.TempDir(), "sessions.db")), time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func newRequest(id approval.RequestID) *approval.Request {
	req := approval.RequestForTest(approval.RequestInfo{
		SenderInfo: approval.LocalSenderForTest("gh", "/usr/bin/gh"),
		Payload:    approval.PayloadForTest(approval.RequestTypeGetSecret),
	})
	req.ID = id
	return req
}

func newKey(t *testing.T) push.VAPIDKey {
	t.Helper()
	key, err := push.NewVAPIDKey()
	require.NoError(t, err)
	return key
}

func TestNewRequestIsPushedEncryptedAndEndedClosesIt(t *testing.T) {
	store, key := openStore(t), newKey(t)
	service := newFakePushService(t, http.StatusCreated)
	phone := subscribe(t, store, "phone", service.URL+"/phone")
	s := NewSender(store, key, 0)
	req := newRequest("req-1")

	s.RequestCreated(approval.Pending{Request: req, ExpiresAt: time.Now().Add(time.Minute)})
	created := service.next(t)
	assertVAPID(t, created.header, key, service.URL)
	assert.Equal(t, "aes128gcm", created.header.Get("Content-Encoding"))
	assert.Equal(t, "high", created.header.Get("Urgency"))
	assert.Len(t, created.header.Get("Topic"), 32)
	assert.Equal(t, createdMessage{ID: "req-1", Action: req.Text.Action, Requester: "gh"}, receive[createdMessage](t, phone, created))

	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SessionName("phone"))})
	ended := service.next(t)
	assert.Equal(t, endedMessage{ID: "req-1"}, receive[endedMessage](t, phone, ended))
	assert.Equal(t, created.header.Get("Topic"), ended.header.Get("Topic"))
}

// Every live session's subscription gets the push.
func TestEverySubscriptionIsPushed(t *testing.T) {
	store := openStore(t)
	service := newFakePushService(t, http.StatusCreated)
	subscribe(t, store, "phone", service.URL+"/phone")
	subscribe(t, store, "laptop", service.URL+"/laptop")

	NewSender(store, newKey(t), 0).RequestCreated(approval.Pending{Request: newRequest("req-1"), ExpiresAt: time.Now().Add(time.Minute)})
	service.next(t)
	service.next(t)
}

func TestRequestEndedWithinTheDelayPushesNothing(t *testing.T) {
	store := openStore(t)
	service := newFakePushService(t, http.StatusCreated)
	subscribe(t, store, "phone", service.URL+"/phone")
	s := NewSender(store, newKey(t), time.Hour)
	req := newRequest("req-1")

	s.RequestCreated(approval.Pending{Request: req, ExpiresAt: time.Now().Add(time.Minute)})
	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionExpiredForTest})

	select {
	case p := <-service.pushes:
		t.Fatalf("unexpected push %v", p.header)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestRequestSettledWithoutWaitingPushesNothing(t *testing.T) {
	store := openStore(t)
	service := newFakePushService(t, http.StatusCreated)
	subscribe(t, store, "phone", service.URL+"/phone")
	s := NewSender(store, newKey(t), 0)

	s.RequestEnded(approval.HistoryEntry{Request: newRequest("req-1"), Decision: approval.RuleDecisionForTest("gh", approval.RuleApprove)})
	s.RequestEnded(approval.HistoryEntry{Request: newRequest("req-2"), Decision: approval.DecisionNoOperationForTest})

	select {
	case p := <-service.pushes:
		t.Fatalf("unexpected push %v", p.header)
	case <-time.After(100 * time.Millisecond):
	}
}

// A push service that no longer has the subscription answers 410, and the
// store drops it.
func TestGoneSubscriptionIsDropped(t *testing.T) {
	store := openStore(t)
	service := newFakePushService(t, http.StatusGone)
	subscribe(t, store, "phone", service.URL+"/phone")

	NewSender(store, newKey(t), 0).RequestCreated(approval.Pending{Request: newRequest("req-1"), ExpiresAt: time.Now().Add(time.Minute)})
	service.next(t)
	assert.Eventually(t, func() bool {
		targets, err := store.PushTargets(t.Context())
		return err == nil && len(targets) == 0
	}, 5*time.Second, 10*time.Millisecond)
}

func TestEndedIsPushedAfterTheCreatedRound(t *testing.T) {
	store := openStore(t)
	service := newHeldPushService(t, http.StatusCreated)
	phone := subscribe(t, store, "phone", service.URL+"/phone")
	s := NewSender(store, newKey(t), 0)
	t.Cleanup(s.Close)
	t.Cleanup(service.release)
	req := newRequest("req-1")

	s.RequestCreated(approval.Pending{Request: req, ExpiresAt: time.Now().Add(time.Minute)})
	service.next(t)
	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionExpiredForTest})
	time.Sleep(100 * time.Millisecond)
	testutil.NoRecv(t, service.pushes, "ended pushed while the created push is in flight")

	service.release()
	assert.Equal(t, endedMessage{ID: "req-1"}, receive[endedMessage](t, phone, service.next(t)))
}

func TestCloseWaitsForTheRoundInFlight(t *testing.T) {
	store := openStore(t)
	service := newHeldPushService(t, http.StatusCreated)
	subscribe(t, store, "phone", service.URL+"/phone")
	s := NewSender(store, newKey(t), 0)
	t.Cleanup(service.release)

	s.RequestCreated(approval.Pending{Request: newRequest("req-1"), ExpiresAt: time.Now().Add(time.Minute)})
	service.next(t)
	closed := testutil.Go(func() struct{} { s.Close(); return struct{}{} })
	time.Sleep(100 * time.Millisecond)
	testutil.NoRecv(t, closed, "Close returned while a push is in flight")

	service.release()
	testutil.Recv(t, closed, 5*time.Second, "Close did not return")
}
