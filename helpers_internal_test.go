package jwtauth

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
)

const (
	testSecret = "test-secret-that-is-at-least-32-bytes-long"
	testIssuer = "https://app.test"
)

type testUser struct {
	ID            int64
	Password      string
	RememberToken *string
}

// claimingUser names its own subject and adds claims to its tokens.
type claimingUser struct {
	ID     int64
	Handle string
	Claims map[string]any
}

func (u *claimingUser) JWTIdentifier() string { return u.Handle }

func (u *claimingUser) JWTCustomClaims(context.Context) map[string]any { return u.Claims }

// fakeUsers is an in-memory auth.Users keyed by ID.
type fakeUsers[U any] map[string]*U

func (f fakeUsers[U]) Find(_ context.Context, id string) (*U, error) { return f[id], nil }

func (fakeUsers[U]) FindForLogin(context.Context, string) (*U, error) { return nil, nil }

func (fakeUsers[U]) UpdatePassword(context.Context, *U, string) error { return nil }

func (fakeUsers[U]) UpdateRememberToken(context.Context, *U, string) error { return nil }

// newTestPackage builds the package without Register, with the PLAN §4
// defaults, HS256, and a clock frozen on a whole second.
func newTestPackage(t *testing.T, change func(cfg *Config[testUser])) (*Package[testUser], *laraveltest.Client) {
	t.Helper()

	return newPackageFor(t, fakeUsers[testUser]{"1": {ID: 1}}, change)
}

func newPackageFor[U any](t *testing.T, users fakeUsers[U], change func(cfg *Config[U])) (*Package[U], *laraveltest.Client) {
	t.Helper()

	cfg := Config[U]{
		Secret:           testSecret,
		Algorithm:        HS256,
		TTL:              60 * time.Minute,
		RefreshTTL:       20160 * time.Minute,
		RequiredClaims:   []string{"iss", "iat", "exp", "nbf", "sub", "jti"},
		LockSubject:      true,
		Issuer:           testIssuer,
		BlacklistEnabled: true,
		Users:            users,
	}
	if change != nil {
		change(&cfg)
	}
	p := &Package[U]{
		cfg:  cfg,
		keys: keyset{method: jwt.SigningMethodHS256, signKey: []byte(cfg.Secret), verifyKey: []byte(cfg.Secret)},
	}
	if cfg.LockSubject {
		p.prv = subjectLock[U]()
	}

	return p, laraveltest.New(t, laravel.Options{}).FreezeSecond()
}

// validClaims are claims that p accepts at now.
func validClaims[U any](p *Package[U], now time.Time) *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    p.cfg.Issuer,
			Subject:   "1",
			ExpiresAt: jwt.NewNumericDate(now.Add(p.cfg.TTL)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "test-jti",
		},
		Prv: p.prv,
	}
}

// signed signs claims with p's key, bypassing Issue.
func signed[U any](t *testing.T, p *Package[U], claims *Claims) string {
	t.Helper()

	raw, err := jwt.NewWithClaims(p.keys.method, claims).SignedString(p.keys.signKey)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

// unverified decodes raw's claims without checking anything.
func unverified(t *testing.T, raw string) *Claims {
	t.Helper()

	claims := &Claims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		t.Fatal(err)
	}

	return claims
}

func issue[U any](t *testing.T, ctx context.Context, p *Package[U], user *U, opts ...IssueOption) Token {
	t.Helper()

	token, err := p.Issue(ctx, user, opts...)
	if err != nil {
		t.Fatal(err)
	}

	return token
}
