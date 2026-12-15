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
	return SecretFile[AuthToken](d.path(cookieName))
}

// Returns the file that keeps the daemon's VAPID key, made once and never
// replaced (ADR 0025).
func (d StateDir) VAPIDKey() VAPIDKeyFile {
	return VAPIDKeyFile(d.path(vapidKeyName))
}

// Returns the file of the browser sessions (ADR 0025).
func (d StateDir) Sessions() websession.File {
	return websession.File(d.path(sessionsName))
}

// Returns the file that keeps the client secret, so that it is read from the
// Secret Service, with approval, only once (ADR 0022).
func (d StateDir) ClientSecret(id httpproxy.ClientSecretID) SecretFile[httpproxy.ClientSecret] {
	return SecretFile[httpproxy.ClientSecret](d.path(id.Client.Dir(), string(id.API)+clientSecretExt))
}

// Returns the path of elem inside the directory.
func (d StateDir) path(elem ...string) string {
	return filepath.Join(append([]string{string(d)}, elem...)...)
}

// A file that keeps the daemon's VAPID key, which only its owner may read.
type VAPIDKeyFile string

// Returns the key that the file keeps. When it keeps none, makes one and keeps
// that. Errors when the file cannot be read or written, or holds no VAPID key.
func (f VAPIDKeyFile) ReadOrCreate() (push.VAPIDKey, error) {
	var key push.VAPIDKey
	text, err := SecretFile[string](f).ReadOrCreate(func() (string, error) {
		created, err := push.NewVAPIDKey()
		if err != nil {
			return "", err
		}
		text, err := created.MarshalText()
		return string(text), err
	})
	if err != nil {
		return key, err
	}
	if err := key.UnmarshalText([]byte(text)); err != nil {
		return key, fmt.Errorf("%s: %w", f, err)
	}
	return key, nil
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
// create returns and keeps that. Errors when create fails or the file cannot be
// read or written. ReadOr instead only logs a failed write.
func (f SecretFile[T]) ReadOrCreate(create func() (T, error)) (T, error) {
	return f.readOrKeep(create, func(err error) error { return err })
}

// Returns the secret that the file keeps. When it keeps none, returns what
// fetch returns and keeps that. Errors when fetch fails or the file cannot be
// read. A failed write is logged, not returned, so the next call fetches again.
func (f SecretFile[T]) ReadOr(fetch func() (T, error)) (T, error) {
	return f.readOrKeep(fetch, func(err error) error {
		slog.Warn("cannot keep the secret; the next read fetches it again", "file", f, "error", err)
		return nil
	})
}

// Returns the secret that the file keeps, or else what produce returns, which
// it then keeps. A failed write is passed to onWriteError, and its result is
// returned.
func (f SecretFile[T]) readOrKeep(produce func() (T, error), onWriteError func(error) error) (T, error) {
	secret, err := f.Read()
	if !errors.Is(err, os.ErrNotExist) {
		return secret, err
	}
	if secret, err = produce(); err != nil {
		return secret, err
	}
	if err := f.Write(secret); err != nil {
		return secret, onWriteError(err)
	}
	return secret, nil
}
