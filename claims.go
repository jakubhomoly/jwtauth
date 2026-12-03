package jwtauth

import (
	"context"
	"crypto/sha1"
	"encoding/hex"

	"github.com/golang-jwt/jwt/v5"
)

// Claims are a token's payload: the registered claims, the subject lock, and
// any custom claims.
type Claims struct {
	jwt.RegisteredClaims
	// Prv ties the token to a user type when Config.LockSubject is on.
	Prv string `json:"prv,omitempty"`
	// Custom holds every claim that isn't registered or prv. It is merged
	// into the top-level JSON object when encoded and decoded.
	Custom map[string]any `json:"-"`
}

// Identifier is implemented by user types whose token subject isn't their ID
// field.
type Identifier interface {
	JWTIdentifier() string
}

// CustomClaimer is implemented by user types that add claims to every token
// issued for them.
type CustomClaimer interface {
	JWTCustomClaims(ctx context.Context) map[string]any
}

func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s))

	return hex.EncodeToString(sum[:])
}
