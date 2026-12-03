package jwtauth

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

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

// reservedClaims are the claims Claims keeps in typed fields, so Custom can't
// hold them, in any letter case.
var reservedClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true, "prv": true,
}

// plainClaims encodes Claims without its JSON methods.
type plainClaims Claims

// MarshalJSON encodes the claims as one object, with Custom's keys beside the
// registered claims. It fails when a custom claim has a registered claim's
// name.
func (c Claims) MarshalJSON() ([]byte, error) {
	typed, err := json.Marshal(plainClaims(c))
	if err != nil || len(c.Custom) == 0 {
		return typed, err
	}

	object := map[string]json.RawMessage{}
	if err := json.Unmarshal(typed, &object); err != nil {
		return nil, err
	}
	for name, value := range c.Custom {
		if isReserved(name) {
			return nil, collisionError(name)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("jwtauth: encoding the custom claim %q: %w", name, err)
		}
		object[name] = raw
	}

	return json.Marshal(object)
}

// UnmarshalJSON decodes the registered claims and prv into their fields, and
// every other claim into Custom.
func (c *Claims) UnmarshalJSON(data []byte) error {
	var typed plainClaims
	if err := json.Unmarshal(data, &typed); err != nil {
		return err
	}
	var custom map[string]any
	if err := json.Unmarshal(data, &custom); err != nil {
		return err
	}
	for name := range reservedClaims {
		delete(custom, name)
	}
	if len(custom) == 0 {
		custom = nil
	}

	*c = Claims(typed)
	c.Custom = custom

	return nil
}

// Get returns the claim called name: sub, iss, jti, and prv as a string; exp,
// nbf, and iat as a time.Time; aud as a []string; or a custom claim's decoded
// value. It reports false when the token doesn't have the claim.
func (c *Claims) Get(name string) (any, bool) {
	text := func(s string) (any, bool) { return s, s != "" }
	instant := func(d *jwt.NumericDate) (any, bool) {
		if d == nil {
			return nil, false
		}

		return d.Time, true
	}

	switch name {
	case "sub":
		return text(c.Subject)
	case "iss":
		return text(c.Issuer)
	case "jti":
		return text(c.ID)
	case "prv":
		return text(c.Prv)
	case "exp":
		return instant(c.ExpiresAt)
	case "nbf":
		return instant(c.NotBefore)
	case "iat":
		return instant(c.IssuedAt)
	case "aud":
		return []string(c.Audience), len(c.Audience) > 0
	}
	value, ok := c.Custom[name]

	return value, ok
}

// isReserved reports whether name would decode into a typed field.
// encoding/json matches field names with Unicode case folding, so "SUB" and
// "ſub" both land in Subject.
func isReserved(name string) bool {
	for reserved := range reservedClaims {
		if strings.EqualFold(name, reserved) {
			return true
		}
	}

	return false
}

func collisionError(name string) error {
	return fmt.Errorf("jwtauth: the custom claim %q collides with a registered claim", name)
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
