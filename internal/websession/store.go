// Package websession keeps the web UI's browser sessions, local and remote
// alike, across restarts (ADR 0025).
package websession

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/randhex"
	"github.com/nikicat/secrets-dispatcher/internal/sqlitetime"
	"github.com/nikicat/secrets-dispatcher/internal/websession/query"
)

//go:generate go tool sqlc generate

//go:embed migrations/*.sql
var migrations embed.FS

// How often a session's last use is written. The stored last use lags the real
// one by up to this much, so a session can expire that much sooner than its
// idle time after its last use.
const touchEvery = time.Minute

// Reports whether a use is due to be written over the stored last use.
func touchDue(lastSeen, now time.Time) bool { return now.Sub(lastSeen) >= touchEvery }

const cookieSize = 32 // bytes, 256 bits

// The store keeps only the cookie's hash, so the database holds no usable
// cookie (ADR 0025).
type Cookie string

func newCookie() (Cookie, error) {
	token, err := randhex.String(cookieSize)
	return Cookie(token), err
}

func (c Cookie) hash() []byte {
	h := sha256.Sum256([]byte(c))
	return h[:]
}

// A live session.
type Session struct {
	Name     approval.SessionName `json:"name"`
	Created  time.Time            `json:"created"`
	LastSeen time.Time            `json:"last_seen"`
}

// No live session has the given cookie or name.
var ErrNoSession = errors.New("no such session")

// A session expires after it goes unused for the store's idle time (ADR 0025).
type Store struct {
	db   *sql.DB
	q    *query.Queries
	idle time.Duration
}

// The path of a sessions database.
type File string

// Opens the store in the given database file, which it creates readable by its
// owner only, and brings the file's schema up to date.
func Open(ctx context.Context, file File, idle time.Duration) (*Store, error) {
	if err := createPrivate(file); err != nil {
		return nil, err
	}
	// Foreign keys are on, so a session's push subscription goes with it.
	db, err := sql.Open("sqlite", string(file)+"?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// One connection, so that writes never meet SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate %s: %w", file, err), db.Close())
	}
	return &Store{db: db, q: query.New(db), idle: idle}, nil
}

// Creates the file if it is missing, readable by its owner only. An existing
// file keeps its mode.
func createPrivate(file File) error {
	f, err := os.OpenFile(string(file), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func migrate(ctx context.Context, db *sql.DB) error {
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, dir)
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

// Returns the time before which a session's last use makes it expired.
func (s *Store) expiredBefore(now time.Time) sqlitetime.Time {
	return sqlitetime.Time{Time: now.Add(-s.idle)}
}

// Starts a session with the given name and returns its cookie. A live session
// of that name ends, with its push subscription.
func (s *Store) Start(ctx context.Context, name approval.SessionName) (Cookie, error) {
	c, err := newCookie()
	if err != nil {
		return "", err
	}
	now := time.Now()
	// Expired sessions are dropped here, since nothing else deletes them.
	if err := s.q.DeleteExpired(ctx, s.expiredBefore(now)); err != nil {
		return "", err
	}
	return c, s.q.StartSession(ctx, query.StartSessionParams{Name: name, CookieHash: c.hash(), Now: sqlitetime.Time{Time: now}})
}

// Returns the live session that has the given cookie. Errors with
// ErrNoSession when no live session has it.
func (s *Store) find(ctx context.Context, c Cookie, now time.Time) (query.LookupSessionRow, error) {
	row, err := s.q.LookupSession(ctx, query.LookupSessionParams{CookieHash: c.hash(), ExpiredBefore: s.expiredBefore(now)})
	if errors.Is(err, sql.ErrNoRows) {
		return row, ErrNoSession
	}
	return row, err
}

// Returns the name of the live session whose cookie is c, and records its
// use. Errors with ErrNoSession when no live session has it.
func (s *Store) Lookup(ctx context.Context, c Cookie) (approval.SessionName, error) {
	now := time.Now()
	row, err := s.find(ctx, c, now)
	if err != nil {
		return "", err
	}
	if touchDue(row.LastSeen.Time, now) {
		err = s.q.TouchSession(ctx, query.TouchSessionParams{Name: row.Name, Now: sqlitetime.Time{Time: now}})
	}
	return row.Name, err
}

// Reports whether a live session has the given cookie, without recording a use.
func (s *Store) Live(ctx context.Context, c Cookie) (bool, error) {
	_, err := s.find(ctx, c, time.Now())
	if errors.Is(err, ErrNoSession) {
		return false, nil
	}
	return err == nil, err
}

// Returns the live sessions, by name.
func (s *Store) List(ctx context.Context) ([]Session, error) {
	rows, err := s.q.ListSessions(ctx, s.expiredBefore(time.Now()))
	out := make([]Session, len(rows))
	for i, r := range rows {
		out[i] = Session{Name: r.Name, Created: r.Created.Time, LastSeen: r.LastSeen.Time}
	}
	return out, err
}

// Ends the live session with the given name. Errors with ErrNoSession when no
// live session has that name.
func (s *Store) Revoke(ctx context.Context, name approval.SessionName) error {
	n, err := s.q.RevokeSession(ctx, query.RevokeSessionParams{Name: name, ExpiredBefore: s.expiredBefore(time.Now())})
	if err == nil && n == 0 {
		err = ErrNoSession
	}
	return err
}

// Sets the push subscription of the live session that has the given cookie, in
// place of the one it had. Errors with ErrNoSession when no live session has it.
func (s *Store) SetPushSubscription(ctx context.Context, c Cookie, sub push.Subscription) error {
	n, err := s.q.SetPushSubscription(ctx, query.SetPushSubscriptionParams{
		Endpoint: sub.Endpoint, P256dh: sub.Keys.P256dh, Auth: sub.Keys.Auth,
		CookieHash: c.hash(), ExpiredBefore: s.expiredBefore(time.Now()),
	})
	if err == nil && n == 0 {
		err = ErrNoSession
	}
	return err
}

// Deletes the push subscription of the live session that has the given cookie,
// if it has one. A cookie that no live session has deletes nothing.
func (s *Store) DeletePushSubscription(ctx context.Context, c Cookie) error {
	return s.q.DeletePushSubscription(ctx, query.DeletePushSubscriptionParams{
		CookieHash: c.hash(), ExpiredBefore: s.expiredBefore(time.Now()),
	})
}

// A live session's push subscription.
type PushTarget struct {
	Session      approval.SessionName
	Subscription push.Subscription
}

// Returns the attribute that names the target in a log line.
func (t PushTarget) LogAttr() slog.Attr {
	return slog.Group("push_target", t.Session.LogAttr(), slog.String("endpoint", string(t.Subscription.Endpoint)))
}

// Returns the push subscriptions of the live sessions, by session name.
func (s *Store) PushTargets(ctx context.Context) ([]PushTarget, error) {
	rows, err := s.q.ListPushSubscriptions(ctx, s.expiredBefore(time.Now()))
	out := make([]PushTarget, len(rows))
	for i, r := range rows {
		out[i] = PushTarget{r.Session, push.Subscription{Endpoint: r.Endpoint, Keys: push.Keys{P256dh: r.P256dh, Auth: r.Auth}}}
	}
	return out, err
}

// Deletes the given push subscription, and not a newer one of its session
// (ADR 0025).
func (s *Store) DeletePushTarget(ctx context.Context, t PushTarget) error {
	return s.q.DeletePushTarget(ctx, query.DeletePushTargetParams{Session: t.Session, Endpoint: t.Subscription.Endpoint})
}
