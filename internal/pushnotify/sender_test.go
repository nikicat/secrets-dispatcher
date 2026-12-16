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
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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

// A push service that answers every push with one status and hands the push to
// the test.
type fakePushService struct {
	*httptest.Server
	pushes chan received
	// Held while the test holds the answers.
	answering sync.RWMutex
}

func newFakePushService(t *testing.T, status int) *fakePushService {
	f := &fakePushService{pushes: make(chan received, 8)}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.pushes <- received{r.Header.Clone(), body}
		f.answering.RLock()
		defer f.answering.RUnlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(f.Close)
	return f
}

// Holds the answers to pushes until release is called, or the test ends.
func (f *fakePushService) hold(t *testing.T) (release func()) {
	f.answering.Lock()
	release = sync.OnceFunc(f.answering.Unlock)
	t.Cleanup(release)
	return release
}

func (f *fakePushService) next(t *testing.T) received {
	t.Helper()
	return testutil.Recv(t, f.pushes, 5*time.Second, "no push arrived")
}

// Fails the test when a push arrives within a short wait.
func (f *fakePushService) assertNoPush(t *testing.T) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	testutil.NoRecv(t, f.pushes, "unexpected push")
}

// What a test pushes with: a session store, a push service and the daemon's
// VAPID key.
type fixture struct {
	store   *websession.Store
	service *fakePushService
	key     push.VAPIDKey
}

// Returns a fixture whose push service answers every push with status.
func newFixture(t *testing.T, status int) fixture {
	t.Helper()
	store, err := websession.Open(t.Context(), websession.File(filepath.Join(t.TempDir(), "sessions.db")), time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	key, err := push.NewVAPIDKey()
	require.NoError(t, err)
	return fixture{store, newFakePushService(t, status), key}
}

// Returns a Sender that the test closes when it ends.
func (f fixture) sender(t *testing.T, delay time.Duration) *Sender {
	s := NewSender(f.store, f.key, delay)
	t.Cleanup(s.Close)
	return s
}

// A subscribed browser: the keys that decrypt what is pushed to it.
type browser struct {
	key  *ecdh.PrivateKey
	auth []byte
}

// Starts a session of the given name, and subscribes it at an endpoint of the
// push service.
func (f fixture) subscribe(t *testing.T, name approval.SessionName) browser {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	b := browser{key, make([]byte, 16)}
	_, _ = rand.Read(b.auth)
	cookie, err := f.store.Start(t.Context(), name)
	require.NoError(t, err)
	sub := push.Subscription{
		Endpoint: push.Endpoint(f.service.URL + "/" + string(name)),
		Keys: push.Keys{
			P256dh: push.BrowserKey(b64.EncodeToString(key.PublicKey().Bytes())),
			Auth:   push.AuthSecret(b64.EncodeToString(b.auth)),
		},
	}
	require.NoError(t, f.store.SetPushSubscription(t.Context(), cookie, sub))
	return b
}

// Returns the message's JSON in an aes128gcm body (RFC 8188) encrypted for the
// browser (RFC 8291).
func (b browser) decrypt(t *testing.T, body []byte) []byte {
	t.Helper()
	salt, idLen := body[:16], int(body[20])
	serverKey, ciphertext := body[21:21+idLen], body[21+idLen:]
	require.Equal(t, uint32(recordSize), binary.BigEndian.Uint32(body[16:20]))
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

// smell: hand-rolled JWT check — kept as an oracle independent of golang-jwt,
// which signs the push (RFC 8292). Fix if webpush-go stops using golang-jwt.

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

func newRequest(id approval.RequestID) *approval.Request {
	req := approval.RequestForTest(approval.RequestInfo{
		SenderInfo: approval.LocalSenderForTest("gh", "/usr/bin/gh"),
		Payload:    approval.PayloadForTest(approval.RequestTypeGetSecret),
	})
	req.ID = id
	return req
}

func pending(req *approval.Request) approval.Pending {
	return approval.Pending{Request: req, ExpiresAt: time.Now().Add(time.Minute)}
}

func TestNewRequestIsPushedEncryptedAndEndedClosesIt(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	phone := f.subscribe(t, "phone")
	s := f.sender(t, 0)
	req := newRequest("req-1")

	s.RequestCreated(pending(req))
	created := f.service.next(t)
	assertVAPID(t, created.header, f.key, f.service.URL)
	assert.Equal(t, "aes128gcm", created.header.Get("Content-Encoding"))
	assert.Len(t, created.body, recordSize, "the whole push fits one record")
	assert.Equal(t, "high", created.header.Get("Urgency"))
	assert.Len(t, created.header.Get("Topic"), 32)
	assert.Equal(t, createdMessage{ID: "req-1", Action: req.Text.Action, Target: req.Text.Target, Subject: "gh"}, receive[createdMessage](t, phone, created))

	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(approval.SurfaceNotification)})
	ended := f.service.next(t)
	assert.Equal(t, endedMessage{ID: "req-1"}, receive[endedMessage](t, phone, ended))
	assert.Equal(t, created.header.Get("Topic"), ended.header.Get("Topic"))
}

func TestEndedSkipsTheSessionThatAnswered(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	answered := approval.SessionName("phone")
	f.subscribe(t, answered)
	laptop := f.subscribe(t, "laptop")
	s := f.sender(t, 0)
	req := newRequest("req-1")

	s.RequestCreated(pending(req))
	f.service.next(t)
	f.service.next(t)
	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.Approval(answered)})
	assert.Equal(t, endedMessage{ID: "req-1"}, receive[endedMessage](t, laptop, f.service.next(t)))
	f.service.assertNoPush(t)
}

func TestEverySubscriptionIsPushed(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	f.subscribe(t, "phone")
	f.subscribe(t, "laptop")

	f.sender(t, 0).RequestCreated(pending(newRequest("req-1")))
	f.service.next(t)
	f.service.next(t)
}

func TestRequestEndedWithinTheDelayPushesNothing(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	f.subscribe(t, "phone")
	s := f.sender(t, time.Hour)
	req := newRequest("req-1")

	s.RequestCreated(pending(req))
	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionExpiredForTest})
	f.service.assertNoPush(t)
}

func TestRequestSettledWithoutWaitingPushesNothing(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	f.subscribe(t, "phone")
	s := f.sender(t, 0)

	s.RequestEnded(approval.HistoryEntry{Request: newRequest("req-1"), Decision: approval.RuleDecisionForTest("gh", approval.RuleApprove)})
	s.RequestEnded(approval.HistoryEntry{Request: newRequest("req-2"), Decision: approval.DecisionNoOperationForTest})
	f.service.assertNoPush(t)
}

func TestGoneSubscriptionIsDropped(t *testing.T) {
	f := newFixture(t, http.StatusGone)
	f.subscribe(t, "phone")

	f.sender(t, 0).RequestCreated(pending(newRequest("req-1")))
	f.service.next(t)
	assert.Eventually(t, func() bool {
		targets, err := f.store.PushTargets(t.Context())
		return err == nil && len(targets) == 0
	}, 5*time.Second, 10*time.Millisecond)
}

func TestEndedIsPushedAfterTheCreatedRound(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	phone := f.subscribe(t, "phone")
	s := f.sender(t, 0)
	release := f.service.hold(t)
	req := newRequest("req-1")

	s.RequestCreated(pending(req))
	f.service.next(t)
	s.RequestEnded(approval.HistoryEntry{Request: req, Decision: approval.DecisionExpiredForTest})
	f.service.assertNoPush(t)

	release()
	assert.Equal(t, endedMessage{ID: "req-1"}, receive[endedMessage](t, phone, f.service.next(t)))
}

func TestCloseWaitsForTheRoundInFlight(t *testing.T) {
	f := newFixture(t, http.StatusCreated)
	f.subscribe(t, "phone")
	s := f.sender(t, 0)
	release := f.service.hold(t)

	s.RequestCreated(pending(newRequest("req-1")))
	f.service.next(t)
	closed := testutil.Go(func() struct{} { s.Close(); return struct{}{} })
	time.Sleep(100 * time.Millisecond)
	testutil.NoRecv(t, closed, "Close returned while a push is in flight")

	release()
	testutil.Recv(t, closed, 5*time.Second, "Close did not return")
}

// A created round that Close refuses still frees the ended round that waits
// for it.
func TestCreatedRoundRefusedByCloseFreesTheEndedRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, err := push.NewVAPIDKey()
		require.NoError(t, err)
		s := NewSender(nil, key, time.Minute)
		s.RequestCreated(pending(newRequest("req-1")))
		// Takes the created round's channel, as RequestEnded does.
		created := s.created.take("req-1")
		s.Close()

		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-created:
		default:
			t.Fatal("the refused created round never closed its channel")
		}
	})
}
