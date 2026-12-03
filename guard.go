package jwtauth

import (
	"context"

	"go.laravel.com/web"
)

type requestJWTKey struct{}

type requestJWT struct {
	raw    string
	claims *Claims
}

func guard[T any](r *web.Request) (*T, requestJWT, error) {
	p := From[T](r)
	raw := tokenFrom(r, p.cfg.Sources)
	if raw == "" {
		return nil, requestJWT{}, nil
	}

	claims, err := p.Parse(r, raw)
	if err != nil {
		return nil, requestJWT{}, err
	}
	user, err := p.userFor(r, claims)
	if err != nil {
		return nil, requestJWT{}, err
	}

	return user, requestJWT{raw: raw, claims: claims}, nil
}

func (token requestJWT) attach(r *web.Request) *web.Request {
	if token.claims == nil {
		return r
	}

	return r.WithContext(context.WithValue(r.Context(), requestJWTKey{}, token))
}
