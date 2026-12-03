package jwtauth

import (
	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Attempt verifies credentials with the application's user provider and
// issues a JWT. Failed credentials use Laravel's email validation error.
func Attempt[T any](r *web.Request, login, password string, opts ...IssueOption) (Token, error) {
	user, err := auth.Validate[T](r, login, password)
	if err != nil {
		return Token{}, err
	}
	if user == nil {
		return Token{}, &web.InputError{Fields: validation.Errors{{
			Field:    "email",
			Messages: []string{"These credentials do not match our records."},
		}}}
	}

	return From[T](r).Issue(r, user, opts...)
}

// Logout invalidates the request's token with the configured blacklist grace
// period.
func Logout[T any](r *web.Request) error {
	p := From[T](r)

	return p.Invalidate(r, tokenFor(r, p), false)
}

// RefreshToken exchanges the request's token for a new one. It can accept an
// expired access token that is still inside the refresh window.
func RefreshToken[T any](r *web.Request) (Token, error) {
	p := From[T](r)

	return p.Refresh(r, tokenFor(r, p))
}

// ClaimsOf returns the parsed claims from successful JWT authentication.
func ClaimsOf(r *web.Request) (*Claims, bool) {
	token, ok := r.Context().Value(requestJWTKey{}).(requestJWT)

	return token.claims, ok
}

// TokenOf returns the raw token used for successful JWT authentication, or
// an empty string if no JWT authenticated the request.
func TokenOf(r *web.Request) string {
	token, _ := r.Context().Value(requestJWTKey{}).(requestJWT)

	return token.raw
}

func tokenFor[T any](r *web.Request, p *Package[T]) string {
	if raw := TokenOf(r); raw != "" {
		return raw
	}

	return tokenFrom(r, p.cfg.Sources)
}
