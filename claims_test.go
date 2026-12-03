package jwtauth

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestClaimsJSONRoundTrip(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_800_000_000, 0)
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://app.test",
			Subject:   "42",
			Audience:  jwt.ClaimStrings{"api"},
			ExpiresAt: jwt.NewNumericDate(at.Add(time.Hour)),
			NotBefore: jwt.NewNumericDate(at),
			IssuedAt:  jwt.NewNumericDate(at),
			ID:        "abc",
		},
		Prv:    "lock",
		Custom: map[string]any{"role": "admin", "level": float64(3), "scopes": []any{"read", "write"}},
	}

	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "prv", "role", "level", "scopes"} {
		if _, ok := object[name]; !ok {
			t.Errorf("encoded claims lack top-level %q: %s", name, data)
		}
	}
	if _, ok := object["Custom"]; ok {
		t.Errorf("encoded claims nest Custom: %s", data)
	}

	var decoded Claims
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, claims) {
		t.Errorf("round trip changed the claims:\n got %+v\nwant %+v", decoded, claims)
	}
}

func TestClaimsWithoutCustomDecodeToNilCustom(t *testing.T) {
	t.Parallel()

	var decoded Claims
	if err := json.Unmarshal([]byte(`{"sub":"1","prv":"lock","jti":"x"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Custom != nil || decoded.Subject != "1" || decoded.Prv != "lock" {
		t.Errorf("decoded %+v", decoded)
	}
}

func TestClaimsRejectCustomShadowingRegistered(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"sub", "exp", "prv"} {
		claims := Claims{Custom: map[string]any{name: "x"}}
		if _, err := json.Marshal(claims); err == nil {
			t.Errorf("custom claim %q encoded without an error", name)
		}
	}
}

func TestClaimsGet(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_800_000_000, 0)
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://app.test",
			Subject:   "42",
			Audience:  jwt.ClaimStrings{"api"},
			ExpiresAt: jwt.NewNumericDate(at.Add(time.Hour)),
			NotBefore: jwt.NewNumericDate(at),
			IssuedAt:  jwt.NewNumericDate(at),
			ID:        "abc",
		},
		Prv:    "lock",
		Custom: map[string]any{"role": "admin"},
	}

	want := map[string]any{
		"sub":  "42",
		"iss":  "https://app.test",
		"jti":  "abc",
		"prv":  "lock",
		"exp":  at.Add(time.Hour),
		"nbf":  at,
		"iat":  at,
		"aud":  []string{"api"},
		"role": "admin",
	}
	for name, value := range want {
		got, ok := claims.Get(name)
		if !ok || !reflect.DeepEqual(got, value) {
			t.Errorf("Get(%q) = %v, %v; want %v, true", name, got, ok, value)
		}
	}

	empty := &Claims{}
	for _, name := range []string{"sub", "iss", "jti", "prv", "exp", "nbf", "iat", "aud", "role"} {
		if got, ok := empty.Get(name); ok {
			t.Errorf("Get(%q) on empty claims = %v, true; want false", name, got)
		}
	}
}
