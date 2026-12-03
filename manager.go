package jwtauth

import (
	"context"
	"errors"
	"time"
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
	return Token{}, errors.New("jwtauth: Issue is not implemented")
}

// Parse verifies raw and returns its claims. It returns ErrTokenExpired,
// ErrTokenBlacklisted, ErrSubjectMismatch, or ErrTokenInvalid (wrapping the
// cause) when the token can't be used.
func (p *Package[T]) Parse(ctx context.Context, raw string) (*Claims, error) {
	return nil, errors.New("jwtauth: Parse is not implemented")
}

// Refresh returns a new token for raw's subject, and blacklists raw. raw may
// be expired, as long as it was first issued less than Config.RefreshTTL ago.
func (p *Package[T]) Refresh(ctx context.Context, raw string) (Token, error) {
	return Token{}, errors.New("jwtauth: Refresh is not implemented")
}

// Invalidate blacklists raw, after Config.BlacklistGracePeriod unless forever
// is set, in which case immediately and for good. It does nothing when the
// blacklist is off.
func (p *Package[T]) Invalidate(ctx context.Context, raw string, forever bool) error {
	return errors.New("jwtauth: Invalidate is not implemented")
}
