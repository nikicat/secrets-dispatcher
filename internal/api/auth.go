// Package api provides the REST API for approval management.
package api

import (
	"errors"
	"net/http"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/expiring"
)

// A login token's nonce, which the JWT standard calls its "jti" claim.
type jti string

// The master token, and the one-use login tokens it signs (ADR 0006).
type Auth struct {
	token config.AuthToken

	// The login-token nonces already redeemed, each held until its token expires.
	usedJTIs expiring.Set[jti]
}

func newAuth(token config.AuthToken) *Auth {
	return &Auth{token: token}
}

// Returns the Auth for the master token in dir, and creates and stores a new
// token when dir holds none.
func NewAuth(dir config.StateDir) (*Auth, error) {
	if token, err := dir.Cookie().Read(); err == nil {
		return newAuth(token), nil
	}
	token, err := config.NewAuthToken()
	if err != nil {
		return nil, err
	}
	if err := dir.Cookie().Write(token); err != nil {
		return nil, err
	}
	return newAuth(token), nil
}

// The Bearer credential in a request is not the master token.
var errWrongToken = errors.New("invalid token")

// Checks that r's Authorization header carries the master token. Errors as
// config.ParseAuthorization does, and with errWrongToken when the header
// carries another token.
func (a *Auth) checkBearer(r *http.Request) error {
	token, err := config.ParseAuthorization(r.Header)
	if err != nil {
		return err
	}
	if !token.Equal(a.token) {
		return errWrongToken
	}
	return nil
}

// Returns the master token.
func (a *Auth) Token() config.AuthToken {
	return a.token
}

// Returns the Auth for the master token that dir already holds.
// Errors as config.SecretFile.Read does.
func LoadAuth(dir config.StateDir) (*Auth, error) {
	token, err := dir.Cookie().Read()
	if err != nil {
		return nil, err
	}
	return newAuth(token), nil
}

// Returns a login URL under the given root that carries a fresh JWT, which
// starts a session of the given name.
func (a *Auth) GenerateLoginURL(base apiclient.BaseURL, name approval.SessionName) (string, error) {
	jwt, err := a.GenerateJWT(name)
	if err != nil {
		return "", err
	}
	return base.LoginURL(jwt), nil
}
