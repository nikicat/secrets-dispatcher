package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/push"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
)

// The per-user directory that keeps what must survive a reboot, such as the
// API's auth token and each profile's client secrets. Holds an absolute path,
// or is empty for the default.
type StateDir string

// The auth token's file name in the state directory.
const cookieName = ".cookie"

// The browser sessions' file name in the state directory.
const sessionsName = "sessions.db"

// The VAPID key's file name in the state directory.
const vapidKeyName = "vapid.key"

// The extension of a kept client secret's file name.
const clientSecretExt = ".token"

// Parses a state directory. An empty text is unset (ARCHITECTURE.md, "Command
// line and settings"). Errors when text is a relative path.
func (d *StateDir) UnmarshalText(text []byte) error {
	v := StateDir(text)
	if v != "" && !filepath.IsAbs(string(v)) {
		return fmt.Errorf("state directory must be an absolute path: %q", v)
	}
	*d = v
	return nil
}

// The default state directory as help texts spell it, with $XDG_STATE_HOME
// left unexpanded.
var DefaultStateDirHelp = defaultStateDir("$XDG_STATE_HOME")

func defaultStateDir(base string) string { return filepath.Join(base, appName) }

// Returns the current user's default state directory, under the XDG state home.
func LookupStateDir() (StateDir, error) {
	base, err := stateHome()
	if err != nil {
		return "", fmt.Errorf("find the state directory: %w", err)
	}
	return StateDir(defaultStateDir(base)), nil
}

// Returns d, or the current user's default state directory when d is empty.
func (d StateDir) OrDefault() (StateDir, error) {
	if d != "" {
		return d, nil
	}
	return LookupStateDir()
}

// Returns the file that holds the API's auth token.
func (d StateDir) Cookie() SecretFile[AuthToken] {
	return SecretFile[AuthToken](filepath.Join(string(d), cookieName))
}

// Returns the file that holds the VAPID key that signs Web Push messages, so
// that browsers' subscriptions outlive a restart (ADR 0025).
func (d StateDir) VAPIDKey() SecretFile[push.VAPIDKey] {
	return SecretFile[push.VAPIDKey](filepath.Join(string(d), vapidKeyName))
}

// Returns the file of the browser sessions (ADR 0025).
func (d StateDir) Sessions() websession.File {
	return websession.File(filepath.Join(string(d), sessionsName))
}

// Returns the file that keeps the client secret, so that it is read from the
// Secret Service, with approval, only once (ADR 0022).
func (d StateDir) ClientSecret(id httpproxy.ClientSecretID) SecretFile[httpproxy.ClientSecret] {
	return SecretFile[httpproxy.ClientSecret](filepath.Join(string(d), id.Client.Dir(), string(id.API)+clientSecretExt))
}

// A file that keeps a secret, which only its owner may read.
type SecretFile[T ~string] string

// Returns the secret. Errors with os.ErrNotExist when the file is missing or
// empty.
func (f SecretFile[T]) Read() (T, error) {
	data, err := os.ReadFile(string(f))
	if err == nil && len(data) == 0 {
		err = fmt.Errorf("%s is empty: %w", f, os.ErrNotExist)
	}
	return T(data), err
}

// Writes the secret, readable by the owner only. Creates the file's missing
// directories, also owner-only.
func (f SecretFile[T]) Write(secret T) error {
	if err := os.MkdirAll(filepath.Dir(string(f)), 0o700); err != nil {
		return err
	}
	return os.WriteFile(string(f), []byte(secret), 0o600)
}

// Returns the secret that the file keeps. When it keeps none, returns what
// create returns and keeps that. Errors when the file cannot be read or
// written, unlike ReadOr.
func (f SecretFile[T]) ReadOrCreate(create func() (T, error)) (T, error) {
	secret, err := f.Read()
	if !errors.Is(err, os.ErrNotExist) {
		return secret, err
	}
	if secret, err = create(); err != nil {
		return secret, err
	}
	return secret, f.Write(secret)
}

// Returns the secret that the file keeps. When it keeps none, returns what
// fetch returns and keeps that. A failure to write the file is logged, not
// returned, so the next ReadOr calls fetch again.
func (f SecretFile[T]) ReadOr(fetch func() (T, error)) (T, error) {
	secret, err := f.Read()
	if !errors.Is(err, os.ErrNotExist) {
		return secret, err
	}
	secret, err = fetch()
	if err != nil {
		return secret, err
	}
	if err := f.Write(secret); err != nil {
		slog.Warn("cannot keep the secret; the next read fetches it again", "file", f, "error", err)
	}
	return secret, nil
}
