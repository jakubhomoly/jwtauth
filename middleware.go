package jwtauth

import (
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// Authenticate requires a valid JWT and exposes its user through Laravel's
// request authentication.
func Authenticate[T any]() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		// Via's callback can return only the user. Attach its JWT to the
		// authenticated request before it reaches the handler.
		var token requestJWT
		via := auth.Via(func(r *web.Request) (*T, error) {
			user, jwt, err := guard[T](r)
			token = jwt

			return user, err
		})

		return via.Handle(r, func(r *web.Request) *web.Response {
			return next(token.attach(r))
		})
	})
}

// Optional accepts JWTs on stateless API routes that also serve guests.
// Missing or rejected tokens leave the request unauthenticated.
func Optional[T any]() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		user, token, err := guard[T](r)
		if err != nil && web.StatusOf(err) != http.StatusUnauthorized {
			return web.Fail(err)
		}

		return next(token.attach(r.WithContext(auth.WithUser(r.Context(), user))))
	})
}

// Refresh rotates the request's JWT before the handler runs, logs in the
// token's user, and sends the replacement in the response's Authorization
// header.
type Refresh[T any] struct{}

// Handle stops the request if its token cannot be refreshed.
func (Refresh[T]) Handle(r *web.Request, next web.Next) *web.Response {
	p := From[T](r)
	token, err := RefreshToken[T](r)
	if err != nil {
		return web.Fail(err)
	}
	claims, err := p.Parse(r, token.AccessToken)
	if err != nil {
		return web.Fail(err)
	}
	user, err := p.userFor(r, claims)
	if err != nil {
		return web.Fail(err)
	}

	authenticated := requestJWT{raw: token.AccessToken, claims: claims}.attach(r.WithContext(auth.WithUser(r.Context(), user)))

	return next(authenticated).WithHeader("Authorization", "Bearer "+token.AccessToken)
}

// AuthenticateAndRenew requires a valid JWT and rotates it after the handler
// returns, sending the replacement in the response's Authorization header.
// When the token can no longer be refreshed, the response has no new token.
type AuthenticateAndRenew[T any] struct{}

// Handle leaves the original token usable while the handler runs.
func (AuthenticateAndRenew[T]) Handle(r *web.Request, next web.Next) *web.Response {
	return Authenticate[T]().Handle(r, func(r *web.Request) *web.Response {
		response := next(r)
		// The handler already ran, so a token that can't be renewed (past its
		// refresh window) keeps the handler's response, without a new token.
		token, err := RefreshToken[T](r)
		if err != nil {
			r.Report(err)

			return response
		}

		return response.WithHeader("Authorization", "Bearer "+token.AccessToken)
	})
}
