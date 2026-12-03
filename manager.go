package jwtauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/auth"
	"go.laravel.com/date"
)

// Token is an issued access token, shaped for a JSON response.
type Token struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	// ExpiresIn is the token's lifetime in seconds, or 0 when it never
	// expires.
	ExpiresIn int `json:"expires_in"`
}

// IssueOption changes one issued token.
type IssueOption func(o *issueOptions)

type issueOptions struct {
	claims map[string]any
	ttl    *time.Duration
}

// WithClaims adds custom claims to the issued token. A claim that collides
// with a registered claim or prv makes Issue fail.
func WithClaims(claims map[string]any) IssueOption {
	return func(o *issueOptions) { o.claims = claims }
}

// WithTTL overrides Config.TTL for the issued token.
func WithTTL(ttl time.Duration) IssueOption {
	return func(o *issueOptions) { o.ttl = &ttl }
}

// Issue returns a new token for user.
func (p *Package[T]) Issue(ctx context.Context, user *T, opts ...IssueOption) (Token, error) {
	var o issueOptions
	for _, opt := range opts {
		opt(&o)
	}

	var sub string
	if id, ok := any(user).(Identifier); ok {
		sub = id.JWTIdentifier()
	} else {
		sub = auth.ID(auth.WithUser(ctx, user))
	}
	if sub == "" {
		return Token{}, errors.New("jwtauth: the user has no identifier to use as the token's sub claim")
	}

	custom := map[string]any{}
	if claimer, ok := any(user).(CustomClaimer); ok {
		maps.Copy(custom, claimer.JWTCustomClaims(ctx))
	}
	maps.Copy(custom, o.claims)
	for name := range custom {
		if isReserved(name) {
			return Token{}, collisionError(name)
		}
	}

	ttl := p.cfg.TTL
	if o.ttl != nil {
		ttl = *o.ttl
	}
	now := date.Now(ctx).Truncate(time.Second)
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: sub, IssuedAt: jwt.NewNumericDate(now)},
		Prv:              p.prv,
		Custom:           custom,
	}

	return p.sign(claims, now, ttl)
}

// Parse verifies raw and returns its claims. It returns ErrTokenExpired,
// ErrTokenBlacklisted, ErrSubjectMismatch, or ErrTokenInvalid (wrapping the
// cause) when the token can't be used.
func (p *Package[T]) Parse(ctx context.Context, raw string) (*Claims, error) {
	return p.decode(ctx, raw, forAccess)
}

// Refresh returns a new token for raw's subject, and blacklists raw. raw may
// be expired, as long as it was first issued less than Config.RefreshTTL ago.
func (p *Package[T]) Refresh(ctx context.Context, raw string) (Token, error) {
	old, err := p.decode(ctx, raw, forRefresh)
	if err != nil {
		return Token{}, err
	}

	// The original iat anchors the refresh window to the first login, so a
	// chain of refreshes can't outlive RefreshTTL.
	fresh := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: old.Subject, IssuedAt: old.IssuedAt},
		Prv:              old.Prv,
	}
	for _, name := range p.cfg.PersistentClaims {
		if value, ok := old.Custom[name]; ok {
			if fresh.Custom == nil {
				fresh.Custom = map[string]any{}
			}
			fresh.Custom[name] = value
		}
	}

	token, err := p.sign(fresh, date.Now(ctx).Truncate(time.Second), p.cfg.TTL)
	if err != nil {
		return Token{}, err
	}
	if p.cfg.BlacklistEnabled {
		added, err := p.blacklist(ctx, old, false)
		if err != nil {
			return Token{}, err
		}
		// Without a grace period, only the first of two parallel refreshes of
		// a token may get a replacement.
		if !added && p.cfg.BlacklistGracePeriod == 0 {
			return Token{}, ErrTokenBlacklisted
		}
	}

	return token, nil
}

// Invalidate blacklists raw, after Config.BlacklistGracePeriod unless forever
// is set, in which case immediately and for good. It does nothing when the
// blacklist is off.
func (p *Package[T]) Invalidate(ctx context.Context, raw string, forever bool) error {
	if !p.cfg.BlacklistEnabled {
		return nil
	}
	claims, err := p.decode(ctx, raw, forInvalidate)
	if err != nil {
		return err
	}

	_, err = p.blacklist(ctx, claims, forever)

	return err
}

// sign sets the claims that every new token gets fresh, and signs claims.
func (p *Package[T]) sign(claims *Claims, now time.Time, ttl time.Duration) (Token, error) {
	if p.keys.missing != nil {
		return Token{}, p.keys.missing
	}
	if p.keys.signKey == nil {
		return Token{}, errors.New("jwtauth: no private key is configured, so tokens can be verified but not issued")
	}
	if ttl < 0 || (ttl > 0 && ttl < time.Second) {
		return Token{}, fmt.Errorf("jwtauth: the token TTL %s must be zero or at least a second", ttl)
	}
	if ttl == 0 && slices.Contains(p.cfg.RequiredClaims, "exp") {
		return Token{}, errors.New("jwtauth: a token without expiry needs exp removed from RequiredClaims")
	}

	jti := make([]byte, 16)
	// crypto/rand.Read never returns an error since Go 1.24.
	_, _ = rand.Read(jti)
	claims.ID = base64.RawURLEncoding.EncodeToString(jti)
	claims.Issuer = p.cfg.Issuer
	claims.NotBefore = jwt.NewNumericDate(now)
	if p.cfg.Audience != "" {
		claims.Audience = jwt.ClaimStrings{p.cfg.Audience}
	}
	if ttl > 0 {
		claims.ExpiresAt = jwt.NewNumericDate(now.Add(ttl))
	}

	raw, err := jwt.NewWithClaims(p.keys.method, claims).SignedString(p.keys.signKey)
	if err != nil {
		return Token{}, fmt.Errorf("jwtauth: signing the token: %w", err)
	}

	return Token{AccessToken: raw, TokenType: "bearer", ExpiresIn: int(ttl / time.Second)}, nil
}

// decodeMode is what a caller of decode will do with the token, which decides
// whether an expired or blacklisted token is acceptable.
type decodeMode int

const (
	// forAccess accepts only an unexpired, unblacklisted token.
	forAccess decodeMode = iota
	// forRefresh accepts an expired token inside the refresh window.
	forRefresh
	// forInvalidate is forRefresh without the blacklist check, so logging out
	// twice succeeds.
	forInvalidate
)

// decode verifies raw's signature and claims as mode allows.
func (p *Package[T]) decode(ctx context.Context, raw string, mode decodeMode) (*Claims, error) {
	if raw == "" {
		return nil, ErrTokenAbsent
	}
	if p.keys.missing != nil {
		return nil, p.keys.missing
	}

	now := date.Now(ctx)
	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{p.keys.method.Alg()}),
		jwt.WithLeeway(p.cfg.Leeway),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithIssuedAt(),
	}
	if p.cfg.Issuer != "" {
		options = append(options, jwt.WithIssuer(p.cfg.Issuer))
	}
	if p.cfg.Audience != "" {
		options = append(options, jwt.WithAudience(p.cfg.Audience))
	}

	// The parser only checks the signature: golang-jwt joins an expiry error
	// with every other claim error, so the claims are validated below in two
	// passes to tell an expired token from an invalid one.
	claims := &Claims{}
	parser := jwt.NewParser(append(options, jwt.WithoutClaimsValidation())...)
	if _, err := parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return p.keys.verifyKey, nil }); err != nil {
		return nil, invalid(err)
	}
	validator := jwt.NewValidator(options...)
	if err := validator.Validate(withoutExpiry{claims}); err != nil {
		return nil, invalid(err)
	}
	for _, name := range p.cfg.RequiredClaims {
		if _, ok := claims.Get(name); !ok {
			return nil, invalid(fmt.Errorf("the %s claim is required", name))
		}
	}
	if p.prv != "" && claims.Prv != p.prv {
		return nil, ErrSubjectMismatch
	}

	expired := false
	if err := validator.Validate(claims); err != nil {
		if !errors.Is(err, jwt.ErrTokenExpired) {
			return nil, invalid(err)
		}
		expired = true
	}
	switch {
	case expired && mode == forAccess:
		return nil, ErrTokenExpired
	case expired && !p.refreshable(claims, now), mode == forRefresh && !p.refreshable(claims, now):
		return nil, ErrRefreshExpired
	}

	if mode != forInvalidate && p.cfg.BlacklistEnabled {
		blacklisted, err := p.blacklisted(ctx, claims, now)
		if err != nil {
			return nil, err
		}
		if blacklisted {
			return nil, ErrTokenBlacklisted
		}
	}

	return claims, nil
}

// refreshable reports whether now is inside claims' refresh window, which
// starts at the original iat.
func (p *Package[T]) refreshable(claims *Claims, now time.Time) bool {
	return claims.IssuedAt != nil && now.Before(claims.IssuedAt.Add(p.cfg.RefreshTTL))
}

// withoutExpiry hides exp from the validator, so that its first pass reports
// every failure except expiry.
type withoutExpiry struct{ *Claims }

func (withoutExpiry) GetExpirationTime() (*jwt.NumericDate, error) { return nil, nil }

func invalid(cause error) error {
	return fmt.Errorf("%w: %w", ErrTokenInvalid, cause)
}
