package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The directory where the daemon keeps what survives its restarts, such as the
// API auth token. Holds an absolute path, or is empty for the default.
type StateDir string

// The auth token's file name in the state directory.
const cookieName = ".cookie"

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
func (d StateDir) Cookie() string { return filepath.Join(string(d), cookieName) }

// Reads the API's auth token from the cookie file. The error wraps
// os.ErrNotExist when the daemon has never written one.
func (d StateDir) ReadToken() (AuthToken, error) {
	path := d.Cookie()
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("cookie file %s is empty", path)
	}
	return AuthToken(token), nil
}

// Writes the API's auth token to the cookie file, readable by the owner only.
// Creates the state directory, also owner-only, when it does not exist.
func (d StateDir) WriteToken(token AuthToken) error {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	return os.WriteFile(d.Cookie(), []byte(token), 0o600)
}

// Returns the file that keeps the profile's client secret for the API, so that
// it is read from the Secret Service, with approval, only once (ADR 0022).
func (d StateDir) ClientSecret(profile approval.ProfileName, api approval.HTTPAPIName) KeptSecret {
	return KeptSecret(filepath.Join(string(d), profilesName, string(profile), string(api)+".token"))
}

// A file that keeps a secret, readable by the owner only.
type KeptSecret string

// Returns the kept secret. The error wraps os.ErrNotExist when the file is
// missing or empty.
func (k KeptSecret) Read() (string, error) {
	data, err := os.ReadFile(string(k))
	if err == nil && len(data) == 0 {
		err = fmt.Errorf("%s is empty: %w", k, os.ErrNotExist)
	}
	return string(data), err
}

// Writes the secret, creating its directories owner-only.
func (k KeptSecret) Write(secret string) error {
	if err := os.MkdirAll(filepath.Dir(string(k)), 0o700); err != nil {
		return err
	}
	return os.WriteFile(string(k), []byte(secret), 0o600)
}
