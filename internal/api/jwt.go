package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/randhex"
)

// How long a login link from GenerateLoginURL stays valid.
const LoginLinkLifetime = 5 * time.Minute

// The JWT header for HS256.
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// The claims of a login token. Exp and Iat are in unix seconds. Jti is a random
// nonce, so that the server can redeem each token once (ADR 0006). Name is the
// session that the token starts (ADR 0025).
type jwtClaims struct {
	Exp  int64                `json:"exp"`
	Iat  int64                `json:"iat"`
	Jti  jti                  `json:"jti"`
	Name approval.SessionName `json:"name"`
}

// Returns a new login token for a session of the given name, valid for
// LoginLinkLifetime and redeemable once (ADR 0006).
func (a *Auth) GenerateJWT(name approval.SessionName) (string, error) {
	now := time.Now()

	nonce, err := randhex.String(16)
	if err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}

	header := jwtHeader{
		Alg: "HS256",
		Typ: "JWT",
	}

	claims := jwtClaims{
		Iat:  now.Unix(),
		Exp:  now.Add(LoginLinkLifetime).Unix(),
		Jti:  jti(nonce),
		Name: name,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal header: %w", err)
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal claims: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := headerB64 + "." + claimsB64
	signature := a.sign(signingInput)

	return signingInput + "." + signature, nil
}

// Returns the claims of the given JWT. Errors when it is invalid or expired.
func (a *Auth) ValidateJWT(tokenString string) (*jwtClaims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format")
	}

	headerB64, claimsB64, signatureB64 := parts[0], parts[1], parts[2]

	// Verify signature
	signingInput := headerB64 + "." + claimsB64
	expectedSig := a.sign(signingInput)
	if signatureB64 != expectedSig {
		return nil, fmt.Errorf("invalid signature")
	}

	// Decode and verify header
	headerJSON, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("unmarshal header: %w", err)
	}

	if header.Alg != "HS256" || header.Typ != "JWT" {
		return nil, fmt.Errorf("unsupported JWT type")
	}

	// Decode claims
	claimsJSON, err := base64.RawURLEncoding.DecodeString(claimsB64)
	if err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}

	var claims jwtClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	// Check expiry
	if time.Now().Unix() > claims.Exp {
		return nil, fmt.Errorf("token expired")
	}

	// Every token we mint carries a random jti (single-use enforcement keys on
	// it). A missing jti would make "" the shared nonce for all such tokens,
	// silently breaking replay protection — reject it as malformed instead.
	if claims.Jti == "" {
		return nil, fmt.Errorf("missing jti claim")
	}
	// An absent claim decodes to "" without UnmarshalText.
	if claims.Name == "" {
		return nil, fmt.Errorf("missing name claim")
	}

	return &claims, nil
}

// Returns the session name that a login token carries, and records the token's
// nonce so that it is redeemable once (ADR 0006). Errors when the token is
// invalid, expired or already redeemed.
func (a *Auth) redeemLoginToken(token string) (approval.SessionName, error) {
	claims, err := a.ValidateJWT(token)
	if err != nil {
		return "", err
	}
	if !a.usedJTIs.Add(claims.Jti, time.Unix(claims.Exp, 0)) {
		return "", fmt.Errorf("login token already redeemed or expired")
	}
	return claims.Name, nil
}

// Returns the HMAC-SHA256 of the given data, keyed with the auth token.
func (a *Auth) sign(data string) string {
	h := hmac.New(sha256.New, []byte(a.token))
	h.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
